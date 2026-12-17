use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use hickory_resolver::config::ConnectionConfig;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_resolver::proto::{
    dnssec::{TrustAnchors, rdata::RRSIG},
    rr::{LowerName, RData},
};
use serde::Serialize;
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::dnssec::cache::ValidatingUdpForwarder;
use tdns_resolver::dnssec::{BogusReason, ValidationError, validate_forwarded_a};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use super::reference_peer::{self, PeerMode, PeerQuery};
use super::{Outcome, Scenario, query, read_reply};
use crate::adapter::{Adapter, forwarder};
use crate::{LOOKUP_BOUND, QUIET_WINDOW, ROUTES, Route, require};

const PEER_PORT: u16 = 8854;

#[derive(Serialize)]
pub struct ProductionReport {
    case: &'static str,
    trials: Vec<ProductionTrial>,
}

#[derive(Serialize)]
struct ProductionTrial {
    scenario: Scenario,
    #[serde(skip_serializing_if = "Option::is_none")]
    input: Option<&'static str>,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    bogus_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_reply: Option<ClientReply>,
    peer_queries: Vec<PeerQuery>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct ClientReply {
    rcode: u16,
    ad: bool,
    cd: bool,
    edns_present: bool,
    dnssec_ok: bool,
    answers: Vec<u16>,
    addresses: Vec<Ipv4Addr>,
    signatures: Vec<Signature>,
    ede: Vec<ExtendedError>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct Signature {
    type_covered: u16,
    algorithm: u8,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct ExtendedError {
    code: u16,
    text: String,
}

fn client_reply(reply: Datagram, request: &Datagram) -> io::Result<ClientReply> {
    require(
        reply.is_answer_to(request),
        "validated client reply lost its question or ID",
    )?;
    let message = hickory_resolver::proto::op::Message::from_vec(
        &reply.encode_public().map_err(io::Error::other)?,
    )
    .map_err(io::Error::other)?;
    let ede = message
        .edns
        .as_ref()
        .into_iter()
        .flat_map(|edns| edns.options().get_all(EdnsCode::Unknown(15)))
        .map(|option| match option {
            EdnsOption::Unknown(15, data) if data.len() >= 2 => Ok(ExtendedError {
                code: u16::from_be_bytes([data[0], data[1]]),
                text: std::str::from_utf8(&data[2..])
                    .map_err(io::Error::other)?
                    .to_owned(),
            }),
            _ => Err(io::Error::other("invalid validated reply EDE")),
        })
        .collect::<io::Result<Vec<_>>>()?;
    Ok(ClientReply {
        rcode: message.metadata.response_code.into(),
        ad: message.metadata.authentic_data,
        cd: message.metadata.checking_disabled,
        edns_present: message.edns.is_some(),
        dnssec_ok: message
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok),
        answers: message
            .answers
            .iter()
            .map(|record| record.record_type().into())
            .collect(),
        addresses: message
            .answers
            .iter()
            .filter_map(|record| match record.data {
                RData::A(address) => Some(address.0),
                _ => None,
            })
            .collect(),
        signatures: message
            .answers
            .iter()
            .filter_map(|record| record.try_borrow::<RRSIG>())
            .map(|record| Signature {
                type_covered: record.data().input().type_covered.into(),
                algorithm: record.data().input().algorithm.into(),
            })
            .collect(),
        ede,
    })
}

pub async fn production_trial() -> io::Result<ProductionReport> {
    let mut trials = Vec::new();
    for (scenario, workload, expected, input) in [
        (Scenario::Signed, "signed", "secure", None),
        (
            Scenario::AlteredSignature,
            "altered_signature",
            "bogus",
            None,
        ),
        (
            Scenario::WrongDelegationKey,
            "wrong_delegation_key",
            "bogus",
            None,
        ),
        (
            Scenario::InsecureDelegation,
            "insecure_delegation",
            "insecure",
            None,
        ),
        (
            Scenario::Signed,
            "signed_edns_option",
            "secure",
            Some("client_unknown_edns"),
        ),
        (Scenario::Signed, "signed", "secure", Some("client_no_do")),
        (
            Scenario::AlteredSignature,
            "altered_signature",
            "bogus",
            Some("client_no_do"),
        ),
        (
            Scenario::WrongDelegationKey,
            "wrong_delegation_key",
            "bogus",
            Some("client_no_do"),
        ),
        (
            Scenario::InsecureDelegation,
            "insecure_delegation",
            "insecure",
            Some("client_no_do"),
        ),
        (Scenario::Signed, "signed", "secure", Some("client_no_edns")),
        (
            Scenario::AlteredSignature,
            "altered_signature",
            "bogus",
            Some("client_no_edns"),
        ),
        (
            Scenario::WrongDelegationKey,
            "wrong_delegation_key",
            "bogus",
            Some("client_no_edns"),
        ),
        (
            Scenario::InsecureDelegation,
            "insecure_delegation",
            "insecure",
            Some("client_no_edns"),
        ),
        (Scenario::Signed, "signed", "secure", Some("client_cd")),
        (
            Scenario::AlteredSignature,
            "altered_signature",
            "bogus",
            Some("client_cd"),
        ),
        (
            Scenario::WrongDelegationKey,
            "wrong_delegation_key",
            "bogus",
            Some("client_cd"),
        ),
        (
            Scenario::InsecureDelegation,
            "insecure_delegation",
            "insecure",
            Some("client_cd"),
        ),
        (
            Scenario::Signed,
            "signed",
            "secure",
            Some("client_no_edns_cd"),
        ),
        (
            Scenario::AlteredSignature,
            "altered_signature",
            "bogus",
            Some("client_no_edns_cd"),
        ),
        (
            Scenario::WrongDelegationKey,
            "wrong_delegation_key",
            "bogus",
            Some("client_no_edns_cd"),
        ),
        (
            Scenario::InsecureDelegation,
            "insecure_delegation",
            "insecure",
            Some("client_no_edns_cd"),
        ),
        (
            Scenario::Signed,
            "signed",
            "secure",
            Some("client_no_do_cd"),
        ),
        (
            Scenario::AlteredSignature,
            "altered_signature",
            "bogus",
            Some("client_no_do_cd"),
        ),
        (
            Scenario::WrongDelegationKey,
            "wrong_delegation_key",
            "bogus",
            Some("client_no_do_cd"),
        ),
        (
            Scenario::InsecureDelegation,
            "insecure_delegation",
            "insecure",
            Some("client_no_do_cd"),
        ),
        (
            Scenario::Signed,
            "signed_dual_signature",
            "secure",
            Some("dual_signature"),
        ),
    ] {
        let route = ROUTES[1];
        let (ready_tx, ready_rx) = oneshot::channel();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let queries = Arc::clone(&observed);
        let peer = tokio::spawn(async move {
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
                        .map_err(|_| io::Error::other("production anchor receiver left"))
                },
                move |entry| {
                    queries.lock().unwrap().push(entry);
                    Ok(())
                },
            )
            .await
        });
        let result = async {
            let anchors = timeout(LOOKUP_BOUND, ready_rx)
                .await?
                .map_err(io::Error::other)?;
            let mut query_message = hickory_resolver::proto::op::Message::query();
            query_message.metadata.recursion_desired = true;
            query_message.metadata.checking_disabled = matches!(
                input,
                Some("client_cd" | "client_no_edns_cd" | "client_no_do_cd")
            );
            query_message.add_query(query());
            if input == Some("client_unknown_edns") {
                query_message
                    .edns
                    .get_or_insert_with(hickory_resolver::proto::op::Edns::new)
                    .options_mut()
                    .insert(EdnsOption::Unknown(65_001, vec![1, 2, 3]));
            }
            if !matches!(input, Some("client_no_edns" | "client_no_edns_cd")) {
                query_message
                    .edns
                    .get_or_insert_with(hickory_resolver::proto::op::Edns::new)
                    .set_dnssec_ok(!matches!(input, Some("client_no_do" | "client_no_do_cd")));
            }
            let request = Datagram::decode(&query_message.to_vec().map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
            let sources = OutboundSources::new(Some(route.source), None)?;
            let answer = validate_forwarded_a(
                &request,
                SocketAddr::from((route.peer, PEER_PORT)),
                sources,
                anchors,
                Instant::now() + LOOKUP_BOUND,
            )
            .await;
            let bogus_reason = match &answer {
                Err(ValidationError::BogusAnswer {
                    reason: Some(BogusReason::Signature),
                    ..
                }) => Some("signature"),
                Err(ValidationError::BogusAnswer {
                    reason: Some(BogusReason::MissingDnskey),
                    ..
                }) => Some("missing_dnskey"),
                Err(ValidationError::BogusAnswer { reason: None, .. }) => Some("undetermined"),
                Err(ValidationError::Bogus) => Some("untyped"),
                _ => None,
            };
            let client_reply = match &answer {
                Ok(validated) => {
                    let shaped = validated
                        .client_reply(&request, 1232)
                        .map_err(|error| io::Error::other(format!("client reply: {error:?}")))?;
                    Some(client_reply(shaped, &request)?)
                }
                Err(error) => error
                    .edns_client_reply(&request, 1232)
                    .or_else(|| error.no_edns_client_reply(&request, 1232))
                    .map(|reply| client_reply(reply, &request))
                    .transpose()?,
            };
            sleep(QUIET_WINDOW).await;
            let outcome = match answer {
                Ok(answer) if answer.addresses == [crate::FIRST_ANSWER] => match answer.proof {
                    hickory_resolver::proto::dnssec::Proof::Secure => "secure",
                    hickory_resolver::proto::dnssec::Proof::Insecure => "insecure",
                    other => return Err(io::Error::other(format!("unexpected proof: {other:?}"))),
                },
                Err(ValidationError::Bogus | ValidationError::BogusAnswer { .. }) => "bogus",
                other => {
                    return Err(io::Error::other(format!(
                        "unexpected validation outcome for {workload}: {other:?}"
                    )));
                }
            };
            require(
                outcome == expected,
                "production validator proof disagreed with fixture",
            )?;
            let peer_queries = observed.lock().unwrap().clone();
            let route_ok = !peer_queries.is_empty()
                && peer_queries.iter().all(|row| {
                    // Production egress intentionally lets the kernel
                    // select a source for loopback peers.
                    row.source == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                        && row.receiver == IpAddr::V4(route.peer)
                        && row.rd
                        && row.cd
                        && row.dnssec_ok
                        && row.unknown_edns
                            == (input == Some("client_unknown_edns")).then_some(false)
                });
            if !route_ok {
                return Err(io::Error::other(format!(
                    "production validator route/flags: {}",
                    serde_json::to_string(&peer_queries)?
                )));
            }
            Ok(ProductionTrial {
                scenario,
                input,
                outcome,
                bogus_reason,
                client_reply,
                peer_queries,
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
        trials.push(result?);
    }
    Ok(ProductionReport {
        case: "S05-FORWARD-002",
        trials,
    })
}

#[derive(Serialize)]
pub struct ProductionCacheReport {
    case: &'static str,
    trials: Vec<ProductionCacheTrial>,
}

#[derive(Serialize)]
struct ProductionCacheTrial {
    scenario: Scenario,
    cold: ClientReply,
    warm: ClientReply,
    cold_peer_queries: usize,
    warm_peer_queries: usize,
    cache_entries: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_expiry: Option<ClientReply>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_expiry_peer_queries: Option<usize>,
}

/// Exercise the project-owned validation cache against the same controlled
/// signed peer as the pinned original's cold/warm S05-FORWARD-002 capture.
pub async fn production_cache_trial() -> io::Result<ProductionCacheReport> {
    run_production_cache_trial(false).await
}

pub async fn production_cache_expiry_trial() -> io::Result<ProductionCacheReport> {
    run_production_cache_trial(true).await
}

async fn run_production_cache_trial(expiry: bool) -> io::Result<ProductionCacheReport> {
    let mut trials = Vec::new();
    for (scenario, workload, expected_queries, expected_ede) in [
        (Scenario::Signed, "signed", 8, None),
        (Scenario::AlteredSignature, "altered_signature", 8, Some(6)),
        (
            Scenario::WrongDelegationKey,
            "wrong_delegation_key",
            8,
            Some(9),
        ),
        (Scenario::InsecureDelegation, "insecure_delegation", 8, None),
    ] {
        if expiry
            && !matches!(
                scenario,
                Scenario::AlteredSignature | Scenario::WrongDelegationKey
            )
        {
            continue;
        }
        let route = ROUTES[1];
        let (ready_tx, ready_rx) = oneshot::channel();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let queries = Arc::clone(&observed);
        let peer = tokio::spawn(async move {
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
                        .map_err(|_| io::Error::other("cache anchor receiver left"))
                },
                move |entry| {
                    queries.lock().unwrap().push(entry);
                    Ok(())
                },
            )
            .await
        });
        let result: io::Result<ProductionCacheTrial> = async {
            let anchors = timeout(LOOKUP_BOUND, ready_rx)
                .await?
                .map_err(io::Error::other)?;
            let forwarder = ValidatingUdpForwarder::new(
                SocketAddr::from((route.peer, PEER_PORT)),
                OutboundSources::new(Some(route.source), None)?,
                anchors,
                CacheLimits {
                    entries: NonZeroUsize::new(8).unwrap(),
                    bytes: NonZeroUsize::new(1_048_576).unwrap(),
                },
                1232,
            )
            .map_err(|error| io::Error::other(format!("cache setup: {error:?}")))?;
            let mut query_message = hickory_resolver::proto::op::Message::query();
            query_message.metadata.recursion_desired = true;
            query_message.add_query(query());
            query_message
                .edns
                .get_or_insert_with(hickory_resolver::proto::op::Edns::new)
                .set_dnssec_ok(true);
            let request = Datagram::decode(&query_message.to_vec().map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
            let namespace = Namespace {
                policy_view: 1,
                route: 1,
                route_generation: 1,
                validation_policy: 1,
                validation_generation: 1,
                policy_generation: 1,
            };
            let cold = client_reply(
                forwarder
                    .resolve(&request, namespace, Instant::now() + LOOKUP_BOUND)
                    .await
                    .map_err(|error| io::Error::other(format!("cold cache reply: {error:?}")))?,
                &request,
            )?;
            sleep(QUIET_WINDOW).await;
            let cold_peer_queries = observed.lock().unwrap().len();
            let warm = client_reply(
                forwarder
                    .resolve(&request, namespace, Instant::now() + LOOKUP_BOUND)
                    .await
                    .map_err(|error| io::Error::other(format!("warm cache reply: {error:?}")))?,
                &request,
            )?;
            sleep(QUIET_WINDOW).await;
            let warm_peer_queries = observed.lock().unwrap().len() - cold_peer_queries;
            let cache_entries = forwarder.cache_entries().await;
            if cold_peer_queries != expected_queries {
                return Err(io::Error::other(format!(
                    "{workload}: expected {expected_queries} cold peer queries, saw {cold_peer_queries}"
                )));
            }
            require(warm_peer_queries == 0, "warm DNSSEC cache contacted peer")?;
            require(cache_entries == 1, "DNSSEC cache admission failed")?;
            require(cold.ede.first().map(|value| value.code) == Some(0), "cold peer EDE missing")?;
            require(
                cold.ede.get(1).map(|value| value.code) == expected_ede,
                "cold validation EDE mismatch",
            )?;
            let expected_warm_ede = expected_ede.map_or_else(Vec::new, |code| vec![0, code]);
            require(
                warm.ede.iter().map(|value| value.code).collect::<Vec<_>>()
                    == expected_warm_ede,
                "warm validation EDE mismatch",
            )?;
            require(cold.rcode == warm.rcode && cold.ad == warm.ad && cold.answers == warm.answers,
                "cold and warm DNSSEC result changed")?;
            let (after_expiry, after_expiry_peer_queries) = if expiry {
                sleep(std::time::Duration::from_millis(11_250)).await;
                let after = client_reply(
                    forwarder
                        .resolve(&request, namespace, Instant::now() + LOOKUP_BOUND)
                        .await
                        .map_err(|error| io::Error::other(format!("expired cache reply: {error:?}")))?,
                    &request,
                )?;
                sleep(QUIET_WINDOW).await;
                let count = observed.lock().unwrap().len() - cold_peer_queries;
                require(after == cold, "expired bogus result changed")?;
                require(count > 0, "expired bogus result did not reach peer")?;
                (Some(after), Some(count))
            } else {
                (None, None)
            };
            Ok(ProductionCacheTrial {
                scenario,
                cold,
                warm,
                cold_peer_queries,
                warm_peer_queries,
                cache_entries,
                after_expiry,
                after_expiry_peer_queries,
            })
        }
        .await;
        peer.abort();
        match peer.await {
            Err(error) if error.is_cancelled() => {}
            other if result.is_ok() => {
                return Err(io::Error::other(format!("cache peer exited: {other:?}")));
            }
            _ => {}
        }
        trials.push(result?);
    }
    Ok(ProductionCacheReport {
        case: "S05-FORWARD-002",
        trials,
    })
}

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
