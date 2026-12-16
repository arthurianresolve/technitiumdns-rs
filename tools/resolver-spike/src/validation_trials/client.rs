//! Exercise the real validation adapter through UDP client packets.
//! Only the peer sees the scenario. Neither the resolver nor the cache receives it.
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hickory_resolver::Resolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::{
    dnssec::{Proof, TrustAnchors},
    op::{Edns, Message},
    rr::{LowerName, RecordType},
};
use hickory_resolver::recursor::{DnssecConfig, DnssecPolicy, Recursor, RecursorOptions};
use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

mod dispatcher;
mod views;

use super::query;
use super::reference_peer::{self, CHILDREN, PeerMode, PeerQuery};
use crate::adapter::{
    BoundProvider,
    validation_context::{Entry, Provider, Validation},
};
use crate::{LOOKUP_BOUND, QUIET_WINDOW, ROUTES, Route, require};

#[derive(Serialize)]
pub struct Trial {
    forwarding: bool,
    scenario: &'static str,
    validation: bool,
    peer: Vec<PeerQuery>,
    exchanges: Vec<Exchange>,
}

#[derive(Serialize)]
struct Exchange {
    request: Vec<u8>,
    response: Vec<u8>,
    peer_queries: usize,
}

pub async fn run() -> io::Result<Vec<Trial>> {
    let mut trials = Vec::new();
    for forwarding in [false, true] {
        let cases = [
            "signed",
            "altered_signature",
            "wrong_delegation_key",
            "insecure_delegation",
        ];
        for scenario in cases {
            trials.push(trial(forwarding, scenario, true).await?);
            if !forwarding {
                trials.push(trial(false, scenario, false).await?);
            }
        }
        if forwarding {
            trials.push(trial(true, "altered_signature", false).await?);
        }
    }
    timeout(std::time::Duration::from_secs(8), views::check()).await??;
    Ok(trials)
}

async fn resolve(
    route: Route,
    forwarding: bool,
    validation: bool,
    anchor: Arc<TrustAnchors>,
) -> io::Result<Entry> {
    let question = query();
    let mut connection = ConnectionConfig::udp();
    connection.port = 8854;
    let bound = if forwarding {
        BoundProvider::with_connection(route, connection.clone())?
    } else {
        BoundProvider::for_delegations(route, &CHILDREN)?
    };
    let provider = Provider::new(bound, question.clone(), forwarding && validation);
    let result = if forwarding {
        let mut server = NameServerConfig::udp(route.peer.into());
        server.connections = vec![connection];
        let config = ResolverConfig::from_name_servers(vec![server]);
        let mut builder = Resolver::builder_with_config(config, provider.clone());
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        builder.options_mut().cache_size = 32;
        builder.options_mut().recursion_desired = true;
        if validation {
            builder = builder.with_trust_anchor(anchor);
        }
        let resolver = builder.build().map_err(io::Error::other)?;
        match resolver
            .lookup(question.name().clone(), question.query_type())
            .await
        {
            Ok(answer) => Validation::Returned(answer.message().clone()),
            Err(NetError::Dns(DnsError::DnssecBogus)) => Validation::Bogus,
            Err(error) => return Err(io::Error::other(error)),
        }
    } else {
        let options = RecursorOptions {
            ns_cache_size: 8,
            response_cache_size: 32,
            allow_server: std::iter::once(route.peer)
                .chain(CHILDREN)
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
        let recursor = Recursor::new(
            &[route.peer.into()],
            policy,
            None,
            options,
            provider.clone(),
        )
        .map_err(io::Error::other)?;
        let answer = recursor
            .resolve(question, Instant::now(), false)
            .await
            .map_err(io::Error::other)?;
        if answer
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::A && r.proof == Proof::Bogus)
        {
            Validation::Bogus
        } else {
            Validation::Returned(answer)
        }
    };
    provider.finish(result, validation, forwarding)
}

async fn trial(forwarding: bool, scenario: &'static str, validation: bool) -> io::Result<Trial> {
    let route = ROUTES[1];
    let (ready, rx) = oneshot::channel();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observations = observed.clone();
    let peer = tokio::spawn(async move {
        reference_peer::serve_at(
            scenario,
            SocketAddr::from((route.peer, if forwarding { 8854 } else { 53 })),
            if forwarding {
                PeerMode::Forwarded
            } else {
                PeerMode::ClientIterative
            },
            None,
            move |root| {
                let mut anchor = TrustAnchors::empty();
                anchor.insert_with_name(
                    &root.key().to_public_key().map_err(io::Error::other)?,
                    LowerName::from(root.signer_name()),
                );
                ready
                    .send(Arc::new(anchor))
                    .map_err(|_| io::Error::other("anchor receiver left"))
            },
            move |entry| {
                observations.lock().unwrap().push(entry);
                Ok(())
            },
        )
        .await
    });
    let outcome = timeout(LOOKUP_BOUND, async {
        let anchor = rx.await.map_err(io::Error::other)?;
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        client.connect(server.local_addr()?).await?;
        let mut buffer = [0; 4096];
        let mut exchanges = Vec::new();
        let harness =
            dispatcher::Harness::new(forwarding, validation, anchor, server.local_addr()?)?;
        let mut count = 0;
        for offset in 0..3 {
            let mut request = Message::query();
            request.metadata.id = (if forwarding { 13700 } else { 14700 }) + offset;
            request.metadata.recursion_desired = true;
            request.metadata.checking_disabled = offset == 2;
            request.add_query(query());
            let mut opt = Edns::new();
            opt.set_max_payload(1232).set_dnssec_ok(true);
            request.set_edns(opt);
            let request = request.to_vec().map_err(io::Error::other)?;
            client.send(&request).await?;
            let (n, from) = server.recv_from(&mut buffer).await?;
            if offset == 0 {
                let incoming = Message::from_vec(&buffer[..n]).map_err(io::Error::other)?;
                harness.check_refusals(&incoming, from).await?;
                sleep(QUIET_WINDOW).await;
                require(
                    observed.lock().unwrap().is_empty(),
                    "Q009 refusal reached a peer",
                )?;
            }
            let reply = harness.dispatch(from, buffer[..n].to_vec()).await?;
            require(
                harness.entries() == usize::from(offset) + 1,
                "unexpected resolver call count",
            )?;
            server.send_to(&reply, from).await?;
            let received = client.recv(&mut buffer).await?;
            sleep(QUIET_WINDOW).await;
            let peer_queries = observed.lock().unwrap().len();
            if offset == 0 {
                count = peer_queries;
                require(count > 0, "missing cold lookup")?;
            } else {
                require(peer_queries == count, "cache hit performed another lookup")?;
            }
            exchanges.push(Exchange {
                request,
                response: buffer[..received].to_vec(),
                peer_queries,
            });
        }
        // Exercise plain, AD-aware and post-CD clients against the same entry.
        // Compare with the checked wire result independently of the scenario label.
        let checked = Message::from_vec(&exchanges[1].response).map_err(io::Error::other)?;
        let unchecked = Message::from_vec(&exchanges[2].response).map_err(io::Error::other)?;
        for (ad, cd) in [(false, true), (false, false), (true, false)] {
            let mut plain = Message::query();
            plain.metadata.id = 15000;
            plain.metadata.recursion_desired = true;
            plain.metadata.authentic_data = ad;
            plain.metadata.checking_disabled = cd;
            plain.add_query(query());
            let bytes = harness
                .dispatch(
                    client.local_addr()?,
                    plain.to_vec().map_err(io::Error::other)?,
                )
                .await?;
            let reply = Message::from_vec(&bytes).map_err(io::Error::other)?;
            let baseline = if cd { &unchecked } else { &checked };
            require(
                reply.metadata.response_code == baseline.metadata.response_code
                    && reply.metadata.authentic_data == (ad && baseline.metadata.authentic_data)
                    && reply.metadata.checking_disabled == cd
                    && reply.edns.is_none()
                    && reply
                        .answers
                        .iter()
                        .all(|record| record.record_type() == RecordType::A)
                    && reply.answers.len() == usize::from(!baseline.answers.is_empty()),
                "plain client lost CD isolation, AD policy or record filtering",
            )?;
        }
        sleep(QUIET_WINDOW).await;
        require(
            observed.lock().unwrap().len() == count,
            "plain client performed another lookup",
        )?;
        let peer = observed.lock().unwrap().clone();
        require(
            peer.iter().all(|row| {
                row.listener
                    .is_some_and(|listener| listener.ip() == row.receiver)
            }),
            "missing or mismatched receiving socket",
        )?;
        Ok::<_, io::Error>(Trial {
            forwarding,
            scenario,
            validation,
            peer,
            exchanges,
        })
    })
    .await;
    peer.abort();
    match peer.await {
        Err(err) if err.is_cancelled() => {}
        other => return Err(io::Error::other(format!("peer exited: {other:?}"))),
    }
    outcome?.map_err(|err| {
        io::Error::other(format!(
            "forwarding={forwarding} {scenario} validation={validation}: {err}"
        ))
    })
}
