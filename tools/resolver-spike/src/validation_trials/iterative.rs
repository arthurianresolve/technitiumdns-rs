use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::{
    dnssec::{Proof, TrustAnchors},
    rr::LowerName,
};
use hickory_resolver::recursor::{
    DnssecConfig, DnssecPolicy, Recursor, RecursorError, RecursorOptions,
};
use serde::Serialize;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::reference_peer::{self, CHILDREN, PeerMode, PeerQuery};
use super::{Outcome, Scenario, query, read_reply};
use crate::adapter::{Adapter, AnswerData, BoundProvider, InvalidValidationProof};
use crate::{Backend, FIRST_ANSWER, LOOKUP_BOUND, QUIET_WINDOW, ROUTES, Route, require};

#[derive(Serialize)]
pub struct Report {
    case: &'static str,
    trials: Vec<Trial>,
}

#[derive(Serialize)]
struct Trial {
    scenario: Scenario,
    backend: Backend,
    validation: bool,
    cold: Outcome,
    warm: Outcome,
    cold_queries: Vec<PeerQuery>,
    warm_queries: Vec<PeerQuery>,
    adapter_answer: &'static str,
    adapter_answer_queries: Vec<PeerQuery>,
    wrong_source_control_rejected: bool,
    wrong_do_control_rejected: bool,
}

pub async fn run() -> io::Result<Report> {
    let mut trials = Vec::new();
    for scenario in [
        Scenario::Signed,
        Scenario::AlteredSignature,
        Scenario::WrongDelegationKey,
        Scenario::InsecureDelegation,
    ] {
        for (backend, validation) in [
            (Backend::Mock, false),
            (Backend::Hickory, false),
            (Backend::Hickory, true),
        ] {
            let single = trial(ROUTES[1], scenario, backend, validation, false).await?;
            if matches!(backend, Backend::Hickory) {
                let delegated = trial(ROUTES[1], scenario, backend, validation, true).await?;
                require(
                    serde_json::to_value(&single)? == serde_json::to_value(&delegated)?,
                    "iterative observations differ across authority topologies",
                )?;
            }
            trials.push(single);
        }
    }
    eprintln!("Eight four-authority trials matched the single-peer results.");
    Ok(Report {
        case: "S05-VALIDATION",
        trials,
    })
}

async fn trial(
    route: Route,
    scenario: Scenario,
    backend: Backend,
    validation: bool,
    delegated: bool,
) -> io::Result<Trial> {
    let (ready_tx, ready_rx) = oneshot::channel();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::clone(&observed);
    let address = SocketAddr::from((route.peer, 53));
    let workload = match scenario {
        Scenario::Signed => "signed",
        Scenario::AlteredSignature => "altered_signature",
        Scenario::WrongDelegationKey => "wrong_delegation_key",
        Scenario::InsecureDelegation => "insecure_delegation",
    };
    let mut peer = tokio::spawn(async move {
        reference_peer::serve_at(
            workload,
            address,
            if delegated {
                PeerMode::Delegated
            } else {
                PeerMode::Iterative
            },
            None,
            move |root| {
                let mut anchor = TrustAnchors::empty();
                anchor.insert_with_name(
                    &root.key().to_public_key().map_err(io::Error::other)?,
                    LowerName::from(root.signer_name()),
                );
                ready_tx
                    .send(Arc::new(anchor))
                    .map_err(|_| io::Error::other("iterative anchor receiver left"))
            },
            move |entry| {
                queries.lock().unwrap().push(entry);
                Ok(())
            },
        )
        .await
    });
    let anchor = timeout(LOOKUP_BOUND, ready_rx)
        .await?
        .map_err(io::Error::other)?;
    let adapter = match backend {
        Backend::Mock => Adapter::new(Backend::Mock, route)?,
        Backend::Hickory => {
            let children = if delegated { CHILDREN.as_slice() } else { &[] };
            let options = RecursorOptions {
                ns_cache_size: 8,
                response_cache_size: 32,
                allow_server: std::iter::once(route.peer)
                    .chain(children.iter().copied())
                    .map(|ip| IpAddr::V4(ip).into())
                    .collect(),
                ..RecursorOptions::default()
            };
            let policy = if validation {
                let mut config = DnssecConfig::default();
                config.trust_anchor = Some(anchor);
                DnssecPolicy::ValidateWithStaticKey(config)
            } else {
                DnssecPolicy::SecurityUnaware
            };
            let resolver = Recursor::new(
                &[IpAddr::V4(route.peer)],
                policy,
                None,
                options,
                BoundProvider::for_delegations(route, children)?,
            )
            .map_err(io::Error::other)?;
            require(
                resolver.is_validating() == validation,
                "iterative DNSSEC mode differs",
            )?;
            Adapter::Hickory(Box::new(resolver))
        }
    };
    let cold = lookup(&adapter, &mut peer, scenario, validation).await?;
    sleep(QUIET_WINDOW).await;
    let cold_count = observed.lock().unwrap().len();
    let warm = lookup(&adapter, &mut peer, scenario, validation).await?;
    sleep(QUIET_WINDOW).await;
    let warm_count = observed.lock().unwrap().len();
    let adapter_answer = tokio::select! {
        result = timeout(LOOKUP_BOUND, adapter.lookup_answer(query())) => {
            match result? {
                Ok(answer) if matches!(answer.data, AnswerData::AuthenticatedAddress { address, .. } if address == FIRST_ANSWER) => "authenticated_address",
                Ok(answer) if matches!(answer.data, AnswerData::Address { address } if address == FIRST_ANSWER) => "plain_address",
                Err(error) if error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<InvalidValidationProof>())
                    .is_some_and(|proof| proof.0 == Proof::Bogus) => "bogus_proof_rejected",
                Ok(_) => return Err(io::Error::other("unexpected typed iterative answer")),
                Err(error) => return Err(io::Error::other(format!("unexpected typed iterative error: {error:?}"))),
            }
        }
        result = &mut peer => {
            return Err(io::Error::other(format!("iterative peer ended: {result:?}")));
        }
    };
    sleep(QUIET_WINDOW).await;
    peer.abort();
    match peer.await {
        Err(error) if error.is_cancelled() => {}
        other => {
            return Err(io::Error::other(format!(
                "iterative peer exited: {other:?}"
            )));
        }
    }
    let queries = std::mem::take(&mut *observed.lock().unwrap());
    require(
        !queries.is_empty() && queries.iter().all(|row| row.source == route.source),
        "iterative queries missed the configured source",
    )?;
    let cold_queries = &queries[..cold_count];
    let warm_queries = &queries[cold_count..warm_count];
    let adapter_answer_queries = &queries[warm_count..];
    let verify =
        |rows: &[PeerQuery]| verify_queries(rows, route, backend, validation, scenario, delegated);
    verify(cold_queries)?;
    if delegated {
        let mut swapped = cold_queries.to_vec();
        swapped[1].receiver = route.peer.into();
        require(verify(&swapped).is_err(), "wrong authority was accepted")?;
    }
    let mut wrong_source = cold_queries.to_vec();
    wrong_source[0].source = ROUTES[0].source.into();
    let wrong_source_control_rejected = verify(&wrong_source).is_err();
    let mut wrong_do = cold_queries.to_vec();
    wrong_do[0].dnssec_ok = !wrong_do[0].dnssec_ok;
    let wrong_do_control_rejected = verify(&wrong_do).is_err();
    let expected_proof = match (validation, scenario) {
        (false, _) => Some("indeterminate"),
        (true, Scenario::Signed) => Some("secure"),
        (true, Scenario::InsecureDelegation) => Some("insecure"),
        (true, _) => None,
    };
    let expected_error = if validation && expected_proof.is_none() {
        Some("bogus_proof_rejected")
    } else {
        None
    };
    let expected_answer = match (validation, scenario) {
        (true, Scenario::Signed) => "authenticated_address",
        (true, Scenario::AlteredSignature | Scenario::WrongDelegationKey) => "bogus_proof_rejected",
        _ => "plain_address",
    };
    require(
        [cold.proof, warm.proof] == [expected_proof; 2]
            && [cold.validation_error, warm.validation_error] == [expected_error; 2]
            && [cold.address, warm.address] == [expected_proof.map(|_| FIRST_ANSWER); 2]
            && [cold.signatures, warm.signatures]
                == [usize::from(validation && scenario == Scenario::Signed); 2]
            && adapter_answer == expected_answer
            && warm_queries.is_empty()
            && adapter_answer_queries.is_empty()
            && wrong_source_control_rejected
            && wrong_do_control_rejected,
        "iterative validation, cache, or typed answer differed",
    )?;
    Ok(Trial {
        scenario,
        backend,
        validation,
        cold,
        warm,
        cold_queries: cold_queries.to_vec(),
        warm_queries: warm_queries.to_vec(),
        adapter_answer,
        adapter_answer_queries: adapter_answer_queries.to_vec(),
        wrong_source_control_rejected,
        wrong_do_control_rejected,
    })
}

fn verify_queries(
    rows: &[PeerQuery],
    route: Route,
    backend: Backend,
    validation: bool,
    scenario: Scenario,
    delegated: bool,
) -> io::Result<()> {
    use super::PARENT;
    use crate::QUESTION;

    let [com, parent, leaf] = if delegated { CHILDREN } else { [route.peer; 3] };
    let apex_type = if scenario == Scenario::InsecureDelegation {
        2
    } else {
        48
    };
    // NS referrals, the leaf A, then DNSKEY (or child NS) and DS back to the root.
    let chain = [
        (route.peer, "com.", 2),
        (com, PARENT, 2),
        (parent, QUESTION, 2),
        (leaf, QUESTION, 1),
        (leaf, QUESTION, apex_type),
        (parent, QUESTION, 43),
        (parent, PARENT, 48),
        (com, PARENT, 43),
        (com, "com.", 48),
        (route.peer, "com.", 43),
        (route.peer, ".", 48),
    ];
    let expected = match backend {
        Backend::Mock => &chain[3..4],
        Backend::Hickory if validation => &chain[..],
        Backend::Hickory => &chain[..4],
    };
    require(
        rows.len() == expected.len()
            && rows.iter().zip(expected).all(|(row, &(peer, name, kind))| {
                row.receiver == peer
                    && row.name == name
                    && row.kind == kind
                    && row.source == route.source
                    && !row.rd
                    && !row.cd
                    && row.ecs == Some(false)
                    && row.dnssec_ok == validation
            }),
        "iterative authority, query sequence, source or flags differed",
    )
}

async fn lookup(
    adapter: &Adapter,
    peer: &mut JoinHandle<io::Result<()>>,
    scenario: Scenario,
    validation: bool,
) -> io::Result<Outcome> {
    Ok(tokio::select! {
        result = timeout(LOOKUP_BOUND, adapter.lookup_message(query())) => {
            match result? {
                Ok(reply) => read_reply(reply)?,
                Err(error) if matches!(
                    error.get_ref().and_then(|inner| inner.downcast_ref::<RecursorError>()),
                    Some(RecursorError::Net(NetError::Dns(DnsError::DnssecBogus)))
                ) => Outcome {
                    address: None,
                    proof: None,
                    rcode: None,
                    ad: None,
                    ede: None,
                    signatures: 0,
                    validation_error: Some("dnssec_bogus"),
                },
                Err(error) if error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<InvalidValidationProof>())
                    .is_some_and(|proof| proof.0 == Proof::Bogus) => Outcome {
                    address: None,
                    proof: None,
                    rcode: None,
                    ad: None,
                    ede: None,
                    signatures: 0,
                    validation_error: Some("bogus_proof_rejected"),
                },
                Err(error) => return Err(io::Error::other(format!("{scenario:?} validation {validation}: {error:?}"))),
            }
        }
        result = &mut *peer => {
            return Err(io::Error::other(format!("iterative peer ended: {result:?}")));
        }
    })
}
