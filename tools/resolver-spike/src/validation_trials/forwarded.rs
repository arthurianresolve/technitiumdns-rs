use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use hickory_resolver::config::ConnectionConfig;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::{dnssec::TrustAnchors, rr::LowerName};
use serde::Serialize;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::reference_peer::{self, PeerMode, PeerQuery};
use super::{Outcome, Scenario, query, read_reply};
use crate::adapter::{Adapter, forwarder};
use crate::{LOOKUP_BOUND, QUIET_WINDOW, ROUTES, Route, require};

const PEER_PORT: u16 = 8854;

fn forwarding_connection() -> ConnectionConfig {
    let mut connection = ConnectionConfig::udp();
    connection.port = PEER_PORT;
    connection
}

#[derive(Serialize)]
pub struct Report {
    case: &'static str,
    trials: Vec<Trial>,
}

#[derive(Serialize)]
struct Trial {
    scenario: Scenario,
    validation: bool,
    cold: Outcome,
    warm: Outcome,
    checking_disabled: Outcome,
    cold_queries: Vec<PeerQuery>,
    warm_queries: Vec<PeerQuery>,
    checking_disabled_queries: Vec<PeerQuery>,
    separate_bypass_adapter: bool,
}

pub async fn run() -> io::Result<Report> {
    let mut trials = Vec::new();
    for (scenario, validation) in [
        (Scenario::Signed, true),
        (Scenario::AlteredSignature, true),
        (Scenario::WrongDelegationKey, true),
        (Scenario::InsecureDelegation, true),
        (Scenario::AlteredSignature, false),
    ] {
        trials.push(trial(ROUTES[1], scenario, validation).await?);
    }
    Ok(Report {
        case: "S05-FORWARD-002",
        trials,
    })
}

async fn trial(route: Route, scenario: Scenario, validation: bool) -> io::Result<Trial> {
    let workload = match scenario {
        Scenario::Signed => "signed",
        Scenario::AlteredSignature => "altered_signature",
        Scenario::WrongDelegationKey => "wrong_delegation_key",
        Scenario::InsecureDelegation => "insecure_delegation",
    };
    let (ready_tx, ready_rx) = oneshot::channel();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::clone(&observed);
    let mut peer = tokio::spawn(async move {
        reference_peer::serve_at(
            workload,
            SocketAddr::from((route.peer, PEER_PORT)),
            PeerMode::Forwarded,
            None,
            move |root| {
                let mut anchor = TrustAnchors::empty();
                anchor.insert_with_name(
                    &root.key().to_public_key().map_err(io::Error::other)?,
                    LowerName::from(root.signer_name()),
                );
                ready_tx
                    .send(Arc::new(anchor))
                    .map_err(|_| io::Error::other("forwarding anchor receiver left"))
            },
            move |entry| {
                queries.lock().unwrap().push(entry);
                Ok(())
            },
        )
        .await
    });
    let result = async {
        let anchor = timeout(LOOKUP_BOUND, ready_rx)
            .await?
            .map_err(io::Error::other)?;
        let mut builder = forwarder(route, forwarding_connection())?;
        if validation {
            builder = builder.with_trust_anchor(anchor);
        }
        let adapter = Adapter::HickoryForward(Box::new(builder.build().map_err(io::Error::other)?));
        let cold = lookup(&adapter, &mut peer).await?;
        sleep(QUIET_WINDOW).await;
        let cold_count = observed.lock().unwrap().len();
        let warm = lookup(&adapter, &mut peer).await?;
        sleep(QUIET_WINDOW).await;
        let warm_count = observed.lock().unwrap().len();
        let bypass = if validation {
            Some(Adapter::HickoryForward(Box::new(
                forwarder(route, forwarding_connection())?
                    .build()
                    .map_err(io::Error::other)?,
            )))
        } else {
            None
        };
        let checking_disabled = lookup(bypass.as_ref().unwrap_or(&adapter), &mut peer).await?;
        sleep(QUIET_WINDOW).await;
        let events = observed.lock().unwrap().clone();
        require(
            events.iter().all(|row| {
                row.source == IpAddr::V4(route.source)
                    && row.receiver == IpAddr::V4(route.peer)
                    && row.listener == Some(SocketAddr::from((route.peer, PEER_PORT)))
                    && row.ecs == Some(false)
                    && row.rd
            }),
            "forwarded validator request used an unexpected route or flags",
        )?;
        require(
            cold_count > 0
                && events[..cold_count].iter().any(|row| {
                    row.name == crate::QUESTION && row.kind == 1 && row.dnssec_ok == validation
                }),
            "forwarded validator did not ask the selected peer for A",
        )?;
        require(
            events[cold_count..warm_count]
                .iter()
                .all(|row| row.dnssec_ok == validation)
                && events[warm_count..].iter().all(|row| !row.dnssec_ok),
            "forwarded validator DO flag changed across phases",
        )?;
        Ok(Trial {
            scenario,
            validation,
            cold,
            warm,
            checking_disabled,
            cold_queries: events[..cold_count].to_vec(),
            warm_queries: events[cold_count..warm_count].to_vec(),
            checking_disabled_queries: events[warm_count..].to_vec(),
            separate_bypass_adapter: bypass.is_some(),
        })
    }
    .await;
    peer.abort();
    match peer.await {
        Err(error) if error.is_cancelled() => {}
        other if result.is_ok() => {
            return Err(io::Error::other(format!(
                "forwarding peer exited: {other:?}"
            )));
        }
        _ => {}
    }
    result
}

async fn lookup(adapter: &Adapter, peer: &mut JoinHandle<io::Result<()>>) -> io::Result<Outcome> {
    tokio::select! {
        result = timeout(LOOKUP_BOUND, adapter.lookup_message(query())) => {
            match result? {
                Ok(reply) => read_reply(reply),
                Err(error) if matches!(
                    error.get_ref().and_then(|inner| inner.downcast_ref::<NetError>()),
                    Some(NetError::Dns(DnsError::DnssecBogus))
                ) => Ok(Outcome {
                    address: None,
                    proof: None,
                    rcode: None,
                    ad: None,
                    ede: None,
                    signatures: 0,
                    validation_error: Some("dnssec_bogus"),
                }),
                Err(error) => Err(io::Error::other(format!("forwarded lookup: {error:?}"))),
            }
        }
        result = peer => Err(io::Error::other(format!("forwarding peer ended: {result:?}"))),
    }
}
