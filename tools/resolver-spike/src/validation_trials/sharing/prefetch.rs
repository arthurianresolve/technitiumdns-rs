//! Keep the old answer visible until one held refresh publishes its replacement.
use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use hickory_resolver::proto::rr::Name;
use serde::{Deserialize, Serialize};
use tdns_engine::Dispatcher;
use tdns_transport::{ClientRequest, Ingress, Transport};
use tokio::time::{Instant, sleep, timeout};

use super::{Inputs, NoLocal, Peer, ROUTES, Shared, pool, query, request, require};

#[derive(Deserialize)]
struct Scenario {
    #[serde(flatten)]
    base: Inputs,
    replacement: Ipv4Addr,
    replacement_ttl: u32,
}

#[derive(Serialize)]
pub struct Replay {
    exchanges: Vec<(Vec<u8>, Vec<u8>)>,
    peer_requests: usize,
}

pub async fn replay() -> io::Result<Replay> {
    let scenario = serde_json::from_str(include_str!(
        "../../../../../evidence/s05/resolver-prefetch-inputs.json"
    ))?;
    timeout(Duration::from_secs(8), run(scenario)).await?
}

async fn run(scenario: Scenario) -> io::Result<Replay> {
    let spec = scenario.base;
    let peer = Peer::bind(ROUTES[0].peer).await?;
    let workers = pool(Duration::from_millis(spec.forwarder_timeout_ms))?;
    let client_budget = Duration::from_millis(spec.client_timeout_ms);
    let engine = Dispatcher::new(
        NoLocal,
        Shared {
            workers: workers.clone(),
            client_budget,
        },
        |ingress: Ingress| ingress.peer.ip().is_loopback(),
        1232,
    )?;
    let ask = async |offset: u16| -> io::Result<(Vec<u8>, Vec<u8>)> {
        let wire = request(spec.first_id + offset)?;
        let ingress = Ingress {
            peer: (Ipv4Addr::LOCALHOST, if offset == 5 { 5402 } else { 5401 }).into(),
            proxy_peer: None,
            listener: (Ipv4Addr::LOCALHOST, 5400).into(),
            transport: Transport::Udp,
            deadline: Instant::now() + client_budget,
        };
        let response = engine
            .dispatch(ClientRequest::new(ingress, wire.clone()))
            .await
            .ok_or_else(|| io::Error::other("missing prefetch client answer"))?;
        Ok((wire, response))
    };
    let quiet = async || {
        let mut buf = [0; 4096];
        require(
            timeout(
                Duration::from_millis(spec.observation_ms),
                peer.socket.recv_from(&mut buf),
            )
            .await
            .is_err(),
            "unexpected upstream work during fresh cache hit",
        )
    };
    let mut events = Vec::new();
    let (prime, served) = tokio::join!(ask(0), async {
        let held = peer.hold_forwarded_query(&mut events).await?;
        peer.release_with_ttl(&held, spec.address, spec.ttl).await
    });
    served?;
    let mut exchanges = vec![prime?];
    let generation = || {
        workers
            .cache_entry(0, query())
            .map(|e| e.generation)
            .ok_or_else(|| io::Error::other("lost prefetch entry"))
    };
    let initial = generation()?;
    let zone = Name::from_ascii("example.com.").map_err(io::Error::other)?;
    for (offset, eligibility, trigger) in [
        (1, spec.ttl, 0),
        (2, spec.ttl + 1, spec.ttl),
        (3, spec.ttl, 1),
    ] {
        workers.set_prefetch(0, zone.clone(), eligibility, trigger)?;
        exchanges.push(ask(offset).await?);
        quiet().await?;
        require(
            workers.counts().started == 1 && generation()? == initial,
            "premature prefetch",
        )?;
    }
    workers.set_prefetch(0, zone, spec.ttl, spec.ttl)?;
    exchanges.push(ask(4).await?);
    let held = peer.hold_forwarded_query(&mut events).await?;
    exchanges.push(ask(5).await?);
    quiet().await?;
    let counts = workers.counts();
    require(
        counts.workers == 1
            && counts.waiters == 0
            && counts.started == 2
            && generation()? == initial,
        "fresh hit waited, replaced prematurely or duplicated the refresh",
    )?;
    peer.release_with_ttl(&held, scenario.replacement, scenario.replacement_ttl)
        .await?;
    while workers.counts().workers != 0 {
        sleep(Duration::from_millis(2)).await;
    }
    exchanges.push(ask(6).await?);
    quiet().await?;
    let counts = workers.counts();
    require(
        generation()? > initial
            && counts.completed == 2
            && counts.started == 2
            && counts.waiters == 0
            && events.len() == 2
            && events
                .iter()
                .all(|e| e.source == ROUTES[0].source && e.peer == ROUTES[0].peer),
        "unexpected refresh publication or peer count",
    )?;
    Ok(Replay {
        exchanges,
        peer_requests: events.len(),
    })
}
