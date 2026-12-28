//! S05-FAILURE-001 and S05-FORWARD-002. Hold real encrypted requests while
//! controlling the sibling and inspecting the next scheduling decision.
use super::{observations, schedule};
use crate::{ForwarderLimits, PeerForwarder, ResolveError, resolve_first_success};
use base64::Engine as _;
use hickory_proto::op::{Message, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::time::Duration;
use tdns_cache::{CacheLimits, Namespace};
use tdns_transport::{
    ClientRequest, DoqTrust, IngressLimits, OutboundSources, QuicListener, QuicProtocol,
    TlsIdentity, TlsTrust, serve_doh2,
};
use tdns_wire::datagram::Datagram;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout};

const OWNER: &str = "retry.example.";
const WAIT: Duration = Duration::from_secs(2);
type Candidates = Vec<(PeerForwarder, Namespace)>;

fn query(id: u16, owner: &str) -> Datagram {
    // AAAA takes the direct race path, with no detached A-cache worker deadline.
    let mut msg = Message::query();
    msg.metadata.id = id;
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(
        Name::from_ascii(owner).unwrap(),
        RecordType::AAAA,
    ));
    Datagram::decode(&msg.to_vec().unwrap()).unwrap()
}

fn reply(wire: &[u8]) -> Vec<u8> {
    let request = Message::from_vec(wire).unwrap();
    let mut answer = Message::response(request.metadata.id, OpCode::Query);
    answer.queries = request.queries;
    answer.to_vec().unwrap()
}

fn delayed(peers: &Candidates, name: &str, now: Instant) -> u64 {
    schedule(
        peers,
        &observations(peers, &query(5678, name)),
        now,
        now + WAIT,
    )
    .0
}

fn race(
    peers: &Candidates,
    id: u16,
    budget: Duration,
) -> tokio::task::JoinHandle<Result<Datagram, ResolveError>> {
    let peers = peers.clone();
    tokio::spawn(async move {
        resolve_first_success(
            peers,
            &query(id, OWNER),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Instant::now() + budget,
        )
        .await
    })
}

async fn exercise(quic: bool, enabled: bool, reuse: bool) {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(pair.cert.der())
    );
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        pair.signing_key.serialize_der().try_into().unwrap(),
    )
    .unwrap();
    let sibling = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let limits = ForwarderLimits {
        cache: CacheLimits {
            entries: NonZeroUsize::new(8).unwrap(),
            bytes: NonZeroUsize::new(65536).unwrap(),
        },
        active: NonZeroUsize::new(4).unwrap(),
        waiters: NonZeroUsize::new(4).unwrap(),
        udp_payload: 1232,
        max_ecs_v4: 24,
        max_ecs_v6: 56,
    };
    let udp = PeerForwarder::new(
        sibling.local_addr().unwrap(),
        OutboundSources::default(),
        limits,
    )
    .unwrap();
    let base = udp
        .clone()
        .with_question_backoff(enabled)
        .with_doh_reuse(reuse)
        .with_doq_reuse(reuse);
    let (observed, mut requests) = mpsc::unbounded_channel();
    let (stop, stopped) = oneshot::channel::<()>();
    let shutdown = async { stopped.await.unwrap() };
    let handler = move |request: ClientRequest| {
        let (resume, permit) = oneshot::channel::<()>();
        let msg = Message::from_vec(&request.payload).unwrap();
        assert_eq!(msg.metadata.id, 0);
        assert_eq!(msg.queries[0].name().to_ascii(), OWNER);
        assert_eq!(msg.queries[0].query_type(), RecordType::AAAA);
        observed.send((Instant::now(), resume)).unwrap();
        async move {
            permit.await.ok()?;
            Some(reply(&request.payload))
        }
    };
    let (peer, server) = if quic {
        let listener = QuicListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            QuicProtocol::Doq,
            &identity,
            IngressLimits::default(),
        )
        .unwrap();
        let peer = base
            .for_quic_peer(
                listener.local_addr().unwrap(),
                "localhost",
                DoqTrust::from_pem(pem.as_bytes()).unwrap(),
            )
            .unwrap();
        (peer, tokio::spawn(listener.serve(handler, shutdown)))
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = base
            .for_https_peer(
                addr,
                "localhost",
                &format!("https://localhost:{}/dns-query", addr.port()),
                TlsTrust::from_doh_pem(pem.as_bytes()).unwrap(),
            )
            .unwrap();
        (
            peer,
            tokio::spawn(async move {
                serve_doh2(
                    listener,
                    &identity,
                    IngressLimits::default(),
                    handler,
                    shutdown,
                )
                .await
            }),
        )
    };
    let ns = Namespace {
        policy_view: 1,
        route: 1,
        route_generation: 1,
        validation_policy: 0,
        validation_generation: 1,
        policy_generation: 1,
    };
    let peers = vec![(peer, ns), (udp, ns)];
    let mut wire = [0; 512];
    // Losing an already submitted request to the UDP sibling is cancellation.
    let cancelled = race(&peers, 101, WAIT);
    let (n, src) = sibling.recv_from(&mut wire).await.unwrap();
    let (_, hold) = requests.recv().await.unwrap();
    sibling.send_to(&reply(&wire[..n]), src).await.unwrap();
    assert_eq!(cancelled.await.unwrap().unwrap().id(), 101);
    drop(hold);
    assert_eq!(delayed(&peers, OWNER, Instant::now()), 0);

    let timed_out = race(&peers, 102, Duration::from_millis(350));
    sibling.recv_from(&mut wire).await.unwrap();
    let (_, hold) = requests.recv().await.unwrap();
    assert!(matches!(
        timed_out.await.unwrap(),
        Err(ResolveError::TimedOut)
    ));
    drop(hold);
    let now = Instant::now();
    assert_eq!(
        delayed(&peers, OWNER, now),
        u64::from(enabled),
        "post-send timeout"
    );
    let mut other = peers.clone();
    other[0].1.policy_view += 1;
    assert_eq!(delayed(&other, OWNER, now), 0);
    assert_eq!(delayed(&peers, "other.example.", now), 0);
    assert_eq!(delayed(&peers, OWNER, now + Duration::from_secs(1)), 0);

    if enabled {
        // Immediate UDP success avoids sending the delayed query altogether.
        let repeated = race(&peers, 103, WAIT);
        let (n, src) = sibling.recv_from(&mut wire).await.unwrap();
        sibling.send_to(&reply(&wire[..n]), src).await.unwrap();
        assert_eq!(repeated.await.unwrap().unwrap().id(), 103);
        assert!(requests.try_recv().is_err());
        assert_eq!(delayed(&peers, OWNER, Instant::now()), 1);
    }
    let started = Instant::now();
    let fallback = race(&peers, 104, WAIT);
    sibling.recv_from(&mut wire).await.unwrap();
    let (received, respond) = requests.recv().await.unwrap();
    if enabled {
        assert!(received.duration_since(started) >= super::HEDGE);
    }
    respond.send(()).unwrap();
    assert_eq!(fallback.await.unwrap().unwrap().id(), 104);
    assert_eq!(delayed(&peers, OWNER, Instant::now()), 0);
    let recovered = race(&peers, 105, WAIT);
    sibling.recv_from(&mut wire).await.unwrap();
    let (_, respond) = requests.recv().await.unwrap();
    respond.send(()).unwrap();
    assert_eq!(recovered.await.unwrap().unwrap().id(), 105);
    assert!(requests.try_recv().is_err());
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn s05_failure_001_doh_backoff_requires_a_confirmed_timeout() {
    for (enabled, reuse) in [(true, true), (true, false), (false, true)] {
        timeout(Duration::from_secs(6), exercise(false, enabled, reuse))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn s05_failure_001_doq_backoff_requires_a_confirmed_timeout() {
    for (enabled, reuse) in [(true, true), (true, false), (false, true)] {
        timeout(Duration::from_secs(6), exercise(true, enabled, reuse))
            .await
            .unwrap();
    }
}
