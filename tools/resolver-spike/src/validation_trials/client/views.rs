//! Q010. Keep both peers alive while the dispatcher changes policy and route.
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use hickory_resolver::proto::{
    dnssec::TrustAnchors,
    op::{Edns, Message, ResponseCode},
    rr::{LowerName, RData},
};
use tokio::sync::oneshot;
use tokio::time::sleep;

use super::{PeerMode, PeerQuery, dispatcher::Harness, query, reference_peer};
use crate::{FIRST_ANSWER, QUIET_WINDOW, ROUTES, SECOND_ANSWER, require};

pub async fn check() -> io::Result<()> {
    for identical in [true, false] {
        let mut peers = tokio::task::JoinSet::new();
        let mut anchors = Vec::new();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let arrival = Arc::new(tokio::sync::Notify::new());
        let observations = Arc::new(Mutex::new(Vec::<PeerQuery>::new()));
        for (index, route) in ROUTES.iter().copied().enumerate() {
            let (ready, rx) = oneshot::channel();
            let trace = observations.clone();
            let notice = arrival.clone();
            let both = barrier.clone();
            let workload = if identical || index == 0 {
                "signed"
            } else {
                "signed_second"
            };
            peers.spawn(async move {
                reference_peer::serve_at(
                    workload,
                    SocketAddr::from((route.peer, 8854)),
                    PeerMode::Paired(both),
                    None,
                    move |root| {
                        let mut keys = TrustAnchors::empty();
                        keys.insert_with_name(
                            &root.key().to_public_key().map_err(io::Error::other)?,
                            LowerName::from(root.signer_name()),
                        );
                        ready
                            .send(Arc::new(keys))
                            .map_err(|_| io::Error::other("view anchor receiver left"))
                    },
                    move |row| {
                        trace.lock().unwrap().push(row);
                        notice.notify_one();
                        Ok(())
                    },
                )
                .await
            });
            let anchor = match rx.await {
                Ok(anchor) => anchor,
                Err(_) => {
                    let exit = peers.join_next().await;
                    return Err(io::Error::other(format!(
                        "Q010 {workload} peer exited before readiness: {exit:?}"
                    )));
                }
            };
            anchors.push(anchor);
        }
        let anchors = [anchors.remove(0), anchors.remove(0)];
        for (validation, reverse) in [
            ([true, true], false),
            ([false, true], false),
            ([false, false], false),
            ([true, false], false),
            ([true, false], true),
        ] {
            for start in [0usize, 1] {
                let engine = Harness::views(anchors.clone(), validation, reverse)?;
                let ask = |index: usize| {
                    let mut request = Message::query();
                    request.add_query(query());
                    request.metadata.id = 16000 + index as u16;
                    request.metadata.recursion_desired = true;
                    let mut edns = Edns::new();
                    edns.set_max_payload(1232).set_dnssec_ok(true);
                    request.set_edns(edns);
                    engine.dispatch(
                        SocketAddr::from(([127, 0, 0, 1 + index as u8], 5400)),
                        request.to_vec().unwrap(),
                    )
                };
                for warm in [false, true] {
                    observations.lock().unwrap().clear();
                    let first = ask(start);
                    tokio::pin!(first);
                    if !warm {
                        // Hold the first caller at its initial peer event before polling the
                        // second. Attribution must be observable even for identical replies.
                        tokio::select! {
                            biased;
                            ()=async{
                                while observations.lock().unwrap().is_empty(){arrival.notified().await;}
                            }=>{}
                            _=&mut first=>return Err(io::Error::other("Q010 first view completed without a peer event")),
                        }
                        let entries = observations.lock().unwrap();
                        let expected = ROUTES[start ^ usize::from(reverse)];
                        let matches_first = |rows: &[PeerQuery]| {
                            matches!(rows,[event] if event.receiver==expected.peer && event.source==expected.source
                        && event.kind==1 && event.listener==Some(SocketAddr::from((expected.peer,8854))))
                        };
                        require(
                            matches_first(&entries),
                            "Q010 first view selected the wrong peer",
                        )?;
                        let mut swapped = entries.clone();
                        let wrong = ROUTES[(1 - start) ^ usize::from(reverse)];
                        swapped[0].receiver = wrong.peer.into();
                        swapped[0].listener = Some(SocketAddr::from((wrong.peer, 8854)));
                        swapped[0].source = wrong.source.into();
                        require(
                            !matches_first(&swapped),
                            "Q010 accepted swapped peer attribution",
                        )?;
                    }
                    let (a, b) = tokio::join!(first, ask(1 - start));
                    let replies = if start == 0 { [a?, b?] } else { [b?, a?] };
                    sleep(QUIET_WINDOW).await;
                    let rows = observations.lock().unwrap();
                    for (i, wire) in replies.iter().enumerate() {
                        let reply = Message::from_vec(wire).map_err(io::Error::other)?;
                        let index = if reverse { 1 - i } else { i };
                        let route = ROUTES[index];
                        let expected = if identical || index == 0 {
                            FIRST_ANSWER
                        } else {
                            SECOND_ANSWER
                        };
                        require(
                            reply.metadata.id == 16000 + i as u16
                                && reply.metadata.response_code == ResponseCode::NoError
                                && reply.metadata.authentic_data == validation[i]
                                && reply.answers.len() == 1 + usize::from(validation[i])
                                && reply
                                    .answers
                                    .iter()
                                    .any(|rr| matches!(rr.data,RData::A(a) if a.0==expected)),
                            "Q010 view or validation reply mismatch",
                        )?;
                        let events = rows
                            .iter()
                            .filter(|row| row.receiver == route.peer)
                            .collect::<Vec<_>>();
                        let count = if warm {
                            0
                        } else if validation[i] {
                            8
                        } else {
                            1
                        };
                        require(
                            events.len() == count
                                && events.iter().all(|row| {
                                    row.source == route.source
                                        && row.listener
                                            == Some(SocketAddr::from((route.peer, 8854)))
                                        && row.ecs == Some(false)
                                        && row.rd
                                        && row.cd == validation[i]
                                        && row.dnssec_ok == validation[i]
                                })
                                && events
                                    .iter()
                                    .filter(|row| row.kind == 1 && row.name == crate::QUESTION)
                                    .count()
                                    == usize::from(!warm),
                            "Q010 view destination, validation flags or warm traffic differed",
                        )?;
                    }
                    require(
                        engine.entries() == if warm { 4 } else { 2 },
                        "Q010 dispatch count changed",
                    )?;
                }
            }
        }
        peers.abort_all();
        while let Some(outcome) = peers.join_next().await {
            require(
                matches!(outcome,Err(err) if err.is_cancelled()),
                "Q010 view peer stopped early",
            )?;
        }
    }
    eprintln!(
        "Q010 matched both peers in both orders for ten view, validation and route combinations."
    );
    Ok(())
}
