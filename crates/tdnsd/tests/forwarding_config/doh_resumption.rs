//! S05-FORWARD-003: resumed authentication cannot revive an incomplete HTTP answer.
//! Native trust fixtures use the Linux platform verifier's SSL_CERT_FILE input.
#![cfg(target_os = "linux")]
use super::doh_peer::{NEW, OLD, Running, config, failure, no_reply, query, receive, send, udp};
use super::doh_raw_peer::{Identity, RawPeer};
use super::*;
use rustls::HandshakeKind::{Full, Resumed};

#[derive(Clone, Copy)]
enum Sessions {
    Tls13Tickets(usize),
    Tls12Cache(usize),
    Tls12Tickets,
}

impl Sessions {
    fn identity(self) -> Identity {
        match self {
            Self::Tls13Tickets(tickets) => Identity::tls13(tickets),
            Self::Tls12Cache(entries) => Identity::tls12(entries),
            Self::Tls12Tickets => Identity::tls12_tickets(),
        }
    }

    fn reconnect(self) -> rustls::HandshakeKind {
        match self {
            Self::Tls13Tickets(0) | Self::Tls12Cache(0) => Full,
            _ => Resumed,
        }
    }

    fn handshakes(self, peer: &RawPeer, kinds: &[(usize, rustls::HandshakeKind)]) {
        match self {
            Self::Tls13Tickets(_) => peer.handshakes(kinds),
            Self::Tls12Cache(_) | Self::Tls12Tickets => {
                peer.handshakes_at(rustls::ProtocolVersion::TLSv1_2, kinds);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Interruption {
    Reset,
    TcpFin,
}

impl Interruption {
    fn peer(self, identity: &Identity) -> RawPeer {
        match self {
            Self::Reset => RawPeer::start(identity),
            Self::TcpFin => RawPeer::with_tcp_fin(identity),
        }
    }

    fn release(self, peer: &RawPeer, reset: tokio::sync::oneshot::Sender<()>) {
        match self {
            Self::Reset => reset.send(()).unwrap(),
            Self::TcpFin => {
                peer.fin(1);
                drop(reset);
            }
        }
    }

    fn before_deadline(self, started: Instant, deadline: Duration) {
        if matches!(self, Self::TcpFin) {
            assert!(
                started.elapsed() < deadline,
                "TCP FIN result must precede the configured caller/worker deadlines: {:?}",
                started.elapsed()
            );
        }
    }
}

fn body_failure(client: &UdpSocket, daemon: &Running, expected: &Message) {
    let reply = failure(client, daemon, expected);
    let question = format!("{} A IN", expected.queries[0].name().to_ascii());
    assert_eq!(
        ede_details(&reply),
        vec![
            (
                0,
                format!(
                    "Resolver exception for {question}: Error while copying content to a stream."
                )
            ),
            (13, question),
        ],
    );
}

fn explicit_trial(sessions: Sessions) {
    explicit_interruption_trial(sessions, Interruption::Reset);
}

fn explicit_interruption_trial(sessions: Sessions, interruption: Interruption) {
    let identity = sessions.identity();
    let peer = interruption.peer(&identity);
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, peer.address);
    std::fs::write(&ca, &identity.ca).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "1");
    let client = udp();
    let prime = query(34801, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    let request = peer.receive("prime.lifecycle.example.");
    assert_eq!(request.connection, 1);
    request.answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);
    sessions.handshakes(&peer, &[(1, Full)]);

    let interrupted = query(34802, "reset.lifecycle.example.");
    let started = Instant::now();
    send(&client, &daemon, &interrupted);
    let request = peer.receive("reset.lifecycle.example.");
    assert_eq!(request.connection, 1);
    let (observed, reset) = request.hold_end(NEW);
    observed.blocking_recv().unwrap();
    daemon.sample(&[
        ("active_in_use", 1),
        ("single_flights", 1),
        ("waiters_in_use", 1),
    ]);
    no_reply(&client);
    interruption.release(&peer, reset);
    body_failure(&client, &daemon, &interrupted);
    interruption.before_deadline(started, Duration::from_secs(2));
    daemon.sample(&[
        ("active_in_use", 0),
        ("single_flights", 0),
        ("managed_connections_claimed", 0),
    ]);
    peer.idle(1, 1, 0);
    peer.quiet();

    let retried = query(34803, "reset.lifecycle.example.");
    send(&client, &daemon, &retried);
    let request = peer.receive("reset.lifecycle.example.");
    assert_eq!(request.connection, 2);
    request.answer(OLD);
    receive(&client, daemon.listener, &retried, OLD);
    sessions.handshakes(&peer, &[(1, Full), (2, sessions.reconnect())]);
    let warm = query(34804, "reset.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, OLD);
    peer.posts(3, 3);
    peer.quiet();
    daemon.stop();
    peer.idle(2, 2, 0);
    peer.quiet();
}

#[derive(Clone, Copy)]
enum Route {
    Default,
    Conditional,
    Named,
}

#[derive(Clone, Copy)]
enum Pooling {
    Managed,
    // Omitting connection_pool leaves Hickory's own HTTP/2 session in use.
    Hickory,
}

fn native_config(
    path: &Path,
    peer: SocketAddr,
    unused: SocketAddr,
    route: Route,
    pooling: Pooling,
) -> Option<PathBuf> {
    let mut secure = serde_json::json!({"mode":"https","address":peer,"tls_name":"localhost",
        "source":"127.0.0.1","validate":false});
    if matches!(pooling, Pooling::Managed) {
        secure["connection_pool"] = serde_json::json!({
            "maxConnections":1,"maxIdle":1,"idleTimeoutMs":10000,"maxAgeMs":60000});
    }
    let fallback = serde_json::json!({"mode":"udp","address":unused,"validate":false});
    let view = match route {
        Route::Default => serde_json::json!({"clients":"127.0.0.0/8","default":secure}),
        Route::Conditional => serde_json::json!({"clients":"127.0.0.0/8","default":fallback,
            "rules":[{"domains":["*.lifecycle.example"],"target":secure}]}),
        Route::Named => serde_json::json!({"clients":"127.0.0.0/8","default":fallback,
            "forwarders":[{"name":"secure","target":secure}]}),
    };
    std::fs::write(
        path,
        serde_json::json!({"views":[view],"limits":{
        "workers":1,"queue":0,"waiters":4,"entries":16,"failure_secs":1,
        "client_ms":2000,"worker_ms":3000}})
        .to_string(),
    )
    .unwrap();
    if matches!(route, Route::Named) {
        let authority = path.with_file_name("authority.json");
        std::fs::write(
            &authority,
            serde_json::json!({"generation":1,"zones":[{
            "origin":"lifecycle.example.","serial":1,"forwarder":"secure","records":[]}]})
            .to_string(),
        )
        .unwrap();
        Some(authority)
    } else {
        None
    }
}

fn native_peer_for(identity: &Identity, interruption: Interruption) -> (RawPeer, UdpSocket) {
    // TCP and UDP have independent ephemeral port spaces. Reserve both before
    // starting the daemon, retrying only a collision with another UDP owner.
    for _ in 0..16 {
        let peer = interruption.peer(identity);
        match UdpSocket::bind(peer.address) {
            Ok(guard) => return (peer, guard),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(error) => panic!("UDP peer guard: {error}"),
        }
    }
    panic!("could not reserve a shared TCP/UDP peer port");
}

fn control_udp_guard(guard: &UdpSocket) {
    guard.set_read_timeout(Some(super::doh_peer::WAIT)).unwrap();
    let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    let payload = b"udp-guard-control";
    probe.send_to(payload, guard.local_addr().unwrap()).unwrap();
    let mut packet = [0; 64];
    let (size, source) =
        super::doh_peer::recv_for(guard, &mut packet, super::doh_peer::WAIT).unwrap();
    assert_eq!(source, probe.local_addr().unwrap());
    assert_eq!(&packet[..size], payload);
    guard.set_nonblocking(true).unwrap();
}

fn native_trial(route: Route, sessions: Sessions, pooling: Pooling) {
    native_interruption_trial(route, sessions, pooling, Interruption::Reset);
}

fn native_interruption_trial(
    route: Route,
    sessions: Sessions,
    pooling: Pooling,
    interruption: Interruption,
) {
    let identity = sessions.identity();
    let (peer, plain_guard) = native_peer_for(&identity, interruption);
    let scratch = Scratch::new();
    let path = scratch.0.join("resolver.json");
    let ca = scratch.0.join("ca.pem");
    let guard = UdpSocket::bind("127.0.0.1:0").unwrap();
    control_udp_guard(&plain_guard);
    control_udp_guard(&guard);
    let authority = native_config(
        &path,
        peer.address,
        guard.local_addr().unwrap(),
        route,
        pooling,
    );
    std::fs::write(&ca, &identity.ca).unwrap();
    let daemon = Running::start_native(&path, &ca, authority.as_deref());
    let client = udp();
    let prime = query(34901, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    let request = peer.receive("prime.lifecycle.example.");
    assert_eq!(request.connection, 1);
    request.answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);
    sessions.handshakes(&peer, &[(1, Full)]);

    let interrupted = query(34902, "reset.lifecycle.example.");
    let started = Instant::now();
    send(&client, &daemon, &interrupted);
    let request = peer.receive("reset.lifecycle.example.");
    assert_eq!(request.connection, 1);
    let (observed, reset) = request.hold_end(NEW);
    observed.blocking_recv().unwrap();
    daemon.sample(&[
        ("workers_in_use", 1),
        ("flights", 1),
        ("waiters_in_use", 1),
        (
            "managed_connections_claimed",
            usize::from(matches!(pooling, Pooling::Managed)),
        ),
    ]);
    daemon.sample_sockets(&[
        (
            "tcp_streams",
            usize::from(matches!(pooling, Pooling::Hickory)),
        ),
        ("tcp_connecting", 0),
        ("udp_sockets", 0),
    ]);
    no_reply(&client);
    interruption.release(&peer, reset);
    // Hickory replays once when a reused connection closes. A second FIN on
    // that fresh connection must terminate the lookup without another replay.
    let replayed =
        matches!(pooling, Pooling::Hickory) && matches!(interruption, Interruption::TcpFin);
    if replayed {
        let replay = peer.receive("reset.lifecycle.example.");
        assert_eq!(replay.connection, 2);
        let (observed, reset) = replay.hold_end(NEW);
        observed.blocking_recv().unwrap();
        no_reply(&client);
        peer.fin(2);
        drop(reset);
    }
    body_failure(&client, &daemon, &interrupted);
    interruption.before_deadline(started, Duration::from_millis(1500));
    daemon.sample(&[
        ("workers_in_use", 0),
        ("flights", 0),
        ("waiters_in_use", 0),
        ("managed_connections_claimed", 0),
        ("failure_entries", 1),
        ("cache_entries", 1),
    ]);
    let failed_connections = if replayed { 2 } else { 1 };
    if matches!(pooling, Pooling::Managed) || replayed {
        peer.idle(failed_connections, failed_connections, 0);
    } else {
        peer.counts(1, 1, 0);
    }
    daemon.sample_sockets(&[
        (
            "tcp_streams",
            usize::from(matches!(pooling, Pooling::Hickory) && !replayed),
        ),
        ("tcp_connecting", 0),
        ("udp_sockets", 0),
    ]);
    peer.quiet();
    let cached_failure = query(34903, "reset.lifecycle.example.");
    send(&client, &daemon, &cached_failure);
    body_failure(&client, &daemon, &cached_failure);
    peer.quiet();

    let recovery = query(34904, "recovery.lifecycle.example.");
    send(&client, &daemon, &recovery);
    let request = peer.receive("recovery.lifecycle.example.");
    let recovery_connection = failed_connections + 1;
    assert_eq!(request.connection, recovery_connection);
    request.answer(NEW);
    receive(&client, daemon.listener, &recovery, NEW);
    let mut expected = vec![(1, Full)];
    if replayed {
        expected.push((2, sessions.reconnect()));
    }
    expected.push((recovery_connection, sessions.reconnect()));
    sessions.handshakes(&peer, &expected);
    peer.owners(recovery_connection, recovery_connection, 0, 1);
    let warm = query(34905, "recovery.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, NEW);
    peer.posts(recovery_connection + 1, recovery_connection + 1);
    peer.quiet();

    if matches!(pooling, Pooling::Hickory) {
        // Reset and FIN have different failed-owner lifetimes, checked above.
        // Now close the healthy replacement between queries.
        peer.disconnect(recovery_connection);
        peer.idle(recovery_connection, recovery_connection, 0);
        daemon.sample_sockets(&[
            ("tcp_streams", 0),
            ("tcp_connecting", 0),
            ("udp_sockets", 0),
        ]);
        peer.quiet();
    }

    // The failed question has a declared one-second suppression interval.
    // Only after that interval may a new caller fetch and cache its answer.
    thread::sleep(Duration::from_millis(1100));
    let retried = query(34906, "reset.lifecycle.example.");
    send(&client, &daemon, &retried);
    let request = peer.receive("reset.lifecycle.example.");
    let recovered_connection = if matches!(pooling, Pooling::Managed) {
        recovery_connection
    } else {
        recovery_connection + 1
    };
    assert_eq!(request.connection, recovered_connection);
    request.answer(OLD);
    receive(&client, daemon.listener, &retried, OLD);
    if matches!(pooling, Pooling::Hickory) {
        expected.push((recovered_connection, sessions.reconnect()));
    }
    sessions.handshakes(&peer, &expected);
    let warm = query(34907, "reset.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, OLD);
    daemon.sample(&[
        ("workers_in_use", 0),
        ("flights", 0),
        ("failure_entries", 0),
        ("cache_entries", 3),
    ]);
    peer.posts(recovery_connection + 2, recovery_connection + 2);
    peer.quiet();
    daemon.stop();
    peer.idle(recovered_connection, recovered_connection, 0);
    peer.quiet();
    for guard in [&plain_guard, &guard] {
        assert!(
            matches!(guard.recv_from(&mut [0; 4096]), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
}

#[test]
fn s05_forward_003_explicit_doh_resumes_after_incomplete_response_reset() {
    explicit_trial(Sessions::Tls13Tickets(2));
}

#[test]
fn s05_forward_003_explicit_doh_without_tickets_uses_full_reauthentication() {
    explicit_trial(Sessions::Tls13Tickets(0));
}

#[test]
fn s05_forward_003_native_default_doh_resumes_and_preserves_failure_suppression() {
    native_trial(Route::Default, Sessions::Tls13Tickets(2), Pooling::Managed);
}

#[test]
fn s05_forward_003_native_conditional_doh_resumes_and_preserves_failure_suppression() {
    native_trial(
        Route::Conditional,
        Sessions::Tls13Tickets(2),
        Pooling::Managed,
    );
}

#[test]
fn s05_forward_003_native_named_doh_resumes_and_preserves_failure_suppression() {
    native_trial(Route::Named, Sessions::Tls13Tickets(2), Pooling::Managed);
}

#[test]
fn s05_forward_003_native_doh_without_tickets_uses_full_reauthentication() {
    native_trial(Route::Default, Sessions::Tls13Tickets(0), Pooling::Managed);
}

#[test]
fn s05_forward_003_native_unpooled_default_doh_recovers_reset_and_idle_peer_close() {
    native_trial(Route::Default, Sessions::Tls13Tickets(2), Pooling::Hickory);
}

#[test]
fn s05_forward_003_native_unpooled_conditional_doh_recovers_reset_and_idle_peer_close() {
    native_trial(
        Route::Conditional,
        Sessions::Tls13Tickets(2),
        Pooling::Hickory,
    );
}

#[test]
fn s05_forward_003_native_unpooled_named_doh_recovers_reset_and_idle_peer_close() {
    native_trial(Route::Named, Sessions::Tls13Tickets(2), Pooling::Hickory);
}

#[test]
fn s05_forward_003_native_unpooled_doh_without_tickets_uses_full_reauthentication() {
    native_trial(Route::Default, Sessions::Tls13Tickets(0), Pooling::Hickory);
}

#[test]
fn s05_forward_003_explicit_doh_trust_reload_rejects_a_previously_resumed_identity() {
    trust_reload_trial(Sessions::Tls13Tickets(2));
}

fn trust_reload_trial(sessions: Sessions) {
    let old = sessions.identity();
    let new = sessions.identity();
    let peer = RawPeer::start(&old);
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, peer.address);
    std::fs::write(&ca, &old.ca).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "1");
    let client = udp();
    let prime = query(35001, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    peer.receive("prime.lifecycle.example.").answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);

    let interrupted = query(35002, "reset.lifecycle.example.");
    send(&client, &daemon, &interrupted);
    peer.receive("reset.lifecycle.example.").reset();
    failure(&client, &daemon, &interrupted);
    peer.idle(1, 1, 0);
    peer.quiet();
    let retry = query(35003, "reset.lifecycle.example.");
    send(&client, &daemon, &retry);
    let request = peer.receive("reset.lifecycle.example.");
    assert_eq!(request.connection, 2);
    request.answer(OLD);
    receive(&client, daemon.listener, &retry, OLD);
    sessions.handshakes(&peer, &[(1, Full), (2, Resumed)]);

    std::fs::write(&ca, &new.ca).unwrap();
    daemon.signal("-HUP");
    daemon.event("tdnsd: forwarding published generation=2");
    let rejected = query(35004, "rejected.lifecycle.example.");
    send(&client, &daemon, &rejected);
    assert_eq!(
        ede_details(&failure(&client, &daemon, &rejected)),
        vec![(23, "Upstream TLS certificate rejected".to_owned())]
    );
    peer.idle(3, 2, 1);
    peer.posts(3, 3);
    peer.quiet();

    peer.rotate(&new);
    let recovered = query(35005, "reset.lifecycle.example.");
    send(&client, &daemon, &recovered);
    let request = peer.receive("reset.lifecycle.example.");
    assert_eq!(request.connection, 4);
    request.answer(NEW);
    receive(&client, daemon.listener, &recovered, NEW);
    sessions.handshakes(&peer, &[(1, Full), (2, Resumed), (4, Full)]);
    let warm = query(35006, "reset.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, NEW);
    peer.posts(4, 4);
    peer.quiet();
    daemon.stop();
    peer.idle(4, 3, 1);
    peer.quiet();
}

#[test]
fn s05_forward_003_explicit_doh_tls12_resumes_after_incomplete_response_reset() {
    explicit_trial(Sessions::Tls12Cache(8));
}

#[test]
fn s05_forward_003_explicit_doh_tls12_without_cache_uses_full_reauthentication() {
    explicit_trial(Sessions::Tls12Cache(0));
}

#[test]
fn s05_forward_003_native_default_doh_tls12_resumes_after_incomplete_response_reset() {
    native_trial(Route::Default, Sessions::Tls12Cache(8), Pooling::Managed);
}

#[test]
fn s05_forward_003_native_conditional_doh_tls12_resumes_after_incomplete_response_reset() {
    native_trial(
        Route::Conditional,
        Sessions::Tls12Cache(8),
        Pooling::Managed,
    );
}

#[test]
fn s05_forward_003_native_named_doh_tls12_resumes_after_incomplete_response_reset() {
    native_trial(Route::Named, Sessions::Tls12Cache(8), Pooling::Managed);
}

#[test]
fn s05_forward_003_native_doh_tls12_without_cache_uses_full_reauthentication() {
    native_trial(Route::Default, Sessions::Tls12Cache(0), Pooling::Managed);
}

#[test]
fn s05_forward_003_native_unpooled_default_doh_tls12_recovers_reset_and_idle_peer_close() {
    native_trial(Route::Default, Sessions::Tls12Cache(8), Pooling::Hickory);
}

#[test]
fn s05_forward_003_native_unpooled_conditional_doh_tls12_recovers_reset_and_idle_peer_close() {
    native_trial(
        Route::Conditional,
        Sessions::Tls12Cache(8),
        Pooling::Hickory,
    );
}

#[test]
fn s05_forward_003_native_unpooled_named_doh_tls12_recovers_reset_and_idle_peer_close() {
    native_trial(Route::Named, Sessions::Tls12Cache(8), Pooling::Hickory);
}

#[test]
fn s05_forward_003_native_unpooled_doh_tls12_without_cache_uses_full_reauthentication() {
    native_trial(Route::Default, Sessions::Tls12Cache(0), Pooling::Hickory);
}

#[test]
fn s05_forward_003_explicit_doh_tls12_trust_reload_rejects_a_previously_resumed_identity() {
    trust_reload_trial(Sessions::Tls12Cache(8));
}

#[test]
fn s05_forward_003_explicit_doh_tls12_tickets_resume_after_incomplete_response_reset() {
    explicit_trial(Sessions::Tls12Tickets);
}

#[test]
fn s05_forward_003_native_default_doh_tls12_tickets_resume_after_incomplete_response_reset() {
    native_trial(Route::Default, Sessions::Tls12Tickets, Pooling::Managed);
}

#[test]
fn s05_forward_003_native_conditional_doh_tls12_tickets_resume_after_incomplete_response_reset() {
    native_trial(Route::Conditional, Sessions::Tls12Tickets, Pooling::Managed);
}

#[test]
fn s05_forward_003_native_named_doh_tls12_tickets_resume_after_incomplete_response_reset() {
    native_trial(Route::Named, Sessions::Tls12Tickets, Pooling::Managed);
}

#[test]
fn s05_forward_003_native_unpooled_default_doh_tls12_tickets_recover_reset_and_idle_peer_close() {
    native_trial(Route::Default, Sessions::Tls12Tickets, Pooling::Hickory);
}

#[test]
fn s05_forward_003_native_unpooled_conditional_doh_tls12_tickets_recover_reset_and_idle_peer_close()
{
    native_trial(Route::Conditional, Sessions::Tls12Tickets, Pooling::Hickory);
}

#[test]
fn s05_forward_003_native_unpooled_named_doh_tls12_tickets_recover_reset_and_idle_peer_close() {
    native_trial(Route::Named, Sessions::Tls12Tickets, Pooling::Hickory);
}

#[test]
fn s05_forward_003_explicit_doh_tls12_tickets_trust_reload_rejects_a_previously_resumed_identity() {
    trust_reload_trial(Sessions::Tls12Tickets);
}

#[path = "doh_resumption/tcp_fin.rs"]
mod tcp_fin;
