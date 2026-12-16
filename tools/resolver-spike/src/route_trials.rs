use std::io;
use std::net::Ipv4Addr;

use hickory_resolver::proto::{
    op::Query,
    rr::{Name, RecordType},
};
use serde::Serialize;
use tokio::time::{sleep, timeout};

use crate::peer::{Observation, Peer};
use crate::{
    Adapter, Backend, FIRST_ANSWER, LOOKUP_BOUND, QUESTION, QUIET_WINDOW, ROUTES, Route,
    SECOND_ANSWER, THIRD_ANSWER, require,
};

#[derive(Serialize)]
pub struct RouteTrial {
    backend: Backend,
    default_iteration: RemoteLookup,
    conditional_forward: RemoteLookup,
    forward_after_route_change: RemoteLookup,
    local_answer_over_warm_forward: Ipv4Addr,
    warm_forward_answer: Ipv4Addr,
    local_and_warm_peer_requests: usize,
    wrong_peer_rejected_with_same_answer: bool,
}

#[derive(Serialize)]
struct RemoteLookup {
    peer_queries: Vec<Observation>,
    recursion_desired: bool,
    answer: Ipv4Addr,
}

struct Routing<'a> {
    iterative: &'a Adapter,
    forwarders: [&'a Adapter; 2],
    local: Name,
}

impl Routing<'_> {
    async fn lookup(
        &self,
        query: Query,
        local_enabled: bool,
        (suffix, route): (&Name, usize),
    ) -> io::Result<Ipv4Addr> {
        if local_enabled && query.name() == &self.local {
            return Ok(THIRD_ANSWER);
        }
        if suffix.zone_of(query.name()) {
            return self.forwarders[route].lookup(query).await;
        }
        self.iterative.lookup(query).await
    }
}

pub async fn run(backend: Backend) -> io::Result<RouteTrial> {
    let peers = [
        Peer::bind(ROUTES[0].peer).await?,
        Peer::bind(ROUTES[1].peer).await?,
    ];
    let iterative = Adapter::new(backend, ROUTES[0])?;
    let forwarders = [
        Adapter::forwarding(backend, ROUTES[0])?,
        Adapter::forwarding(backend, ROUTES[1])?,
    ];
    let query = Query::query(Name::from_ascii(QUESTION).unwrap(), RecordType::A);
    let matching_suffix = Name::from_ascii("example.com.").unwrap();
    let unrelated_suffix = Name::from_ascii("other.example.com.").unwrap();
    let policy = Routing {
        iterative: &iterative,
        forwarders: [&forwarders[0], &forwarders[1]],
        local: query.name().clone(),
    };

    let default_iteration = remote_lookup(
        &policy,
        &peers,
        &query,
        (&unrelated_suffix, 1),
        (0, false, FIRST_ANSWER),
    )
    .await?;
    let conditional_forward = remote_lookup(
        &policy,
        &peers,
        &query,
        (&matching_suffix, 1),
        (1, true, FIRST_ANSWER),
    )
    .await?;
    let forward_after_route_change = remote_lookup(
        &policy,
        &peers,
        &query,
        (&matching_suffix, 0),
        (0, true, SECOND_ANSWER),
    )
    .await?;
    require(
        default_iteration.answer == conditional_forward.answer
            && verify_forward(
                ROUTES[0],
                &conditional_forward.peer_queries,
                conditional_forward.recursion_desired,
            )
            .is_err(),
        "observations accepted the default peer for an equal forwarder answer",
    )?;

    let local_then_warm = async {
        let local = policy
            .lookup(query.clone(), true, (&matching_suffix, 1))
            .await?;
        let warm = policy
            .lookup(query.clone(), false, (&matching_suffix, 1))
            .await?;
        sleep(QUIET_WINDOW).await;
        Ok::<_, io::Error>((local, warm))
    };
    let (mut first, mut second) = ([0; 4096], [0; 4096]);
    let (local, warm) = tokio::select! {
        biased;
        packet = peers[0].socket.recv_from(&mut first) => { packet?; return Err(io::Error::other("local or warm lookup reached default peer")); }
        packet = peers[1].socket.recv_from(&mut second) => { packet?; return Err(io::Error::other("local or warm lookup reached forwarder")); }
        result = timeout(LOOKUP_BOUND, local_then_warm) => result??,
    };
    require(
        local == THIRD_ANSWER && warm == FIRST_ANSWER,
        "local or warm route returned the wrong answer",
    )?;
    Ok(RouteTrial {
        backend,
        default_iteration,
        conditional_forward,
        forward_after_route_change,
        local_answer_over_warm_forward: local,
        warm_forward_answer: warm,
        local_and_warm_peer_requests: 0,
        wrong_peer_rejected_with_same_answer: true,
    })
}

async fn remote_lookup(
    policy: &Routing<'_>,
    peers: &[Peer; 2],
    query: &Query,
    route: (&Name, usize),
    (index, forwarding, answer): (usize, bool, Ipv4Addr),
) -> io::Result<RemoteLookup> {
    let mut events = Vec::new();
    let mut unexpected = [0; 4096];
    let peer = &peers[index];
    let observe = async {
        let held = if forwarding {
            peer.hold_forwarded_query(&mut events).await?
        } else {
            peer.hold_address_query(&mut events).await?
        };
        let rd = held.wire.metadata.recursion_desired;
        if forwarding {
            verify_forward(ROUTES[index], &events, rd)?;
        } else {
            require(
                !rd && events.iter().all(|event| {
                    event.source == ROUTES[index].source && event.peer == ROUTES[index].peer
                }),
                "default iteration reached the wrong source or peer",
            )?;
        }
        peer.release(&held, answer).await?;
        Ok::<_, io::Error>(rd)
    };
    let (actual, rd) = tokio::select! {
        biased;
        packet = peers[1 - index].socket.recv_from(&mut unexpected) => { packet?; return Err(io::Error::other("wrong route received a DNS question")); }
        result = timeout(LOOKUP_BOUND, async { tokio::try_join!(policy.lookup(query.clone(), false, route), observe) }) => result??,
    };
    require(actual == answer, "unexpected remote answer")?;
    Ok(RemoteLookup {
        answer: actual,
        peer_queries: events,
        recursion_desired: rd,
    })
}

fn verify_forward(route: Route, events: &[Observation], rd: bool) -> io::Result<()> {
    let [event] = events else {
        return Err(io::Error::other(
            "forwarder must receive exactly one question",
        ));
    };
    require(
        rd && event.source == route.source
            && event.peer == route.peer
            && event.question == QUESTION
            && event.record_type == "A",
        "forwarding peer or recursion flag differs",
    )
}
