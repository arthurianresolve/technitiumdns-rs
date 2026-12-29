//! S05-FORWARD-003: ambiguous POST failure and trust rotation must retire old sessions.
use super::doh_peer::{
    NEW, OLD, Running, WAIT, check_reply, config, query, receive, send, tcp, udp,
};
use super::doh_raw_peer::{Identity, RawPeer};
use super::*;

fn failure(client: &UdpSocket, daemon: &Running, expected: &Message) -> Message {
    let mut packet = [0; 4096];
    let (size, source) = client.recv_from(&mut packet).unwrap();
    assert_eq!(source, daemon.listener);
    let reply = Message::from_vec(&packet[..size]).unwrap();
    assert_eq!(reply.metadata.id, expected.metadata.id);
    assert_eq!(reply.queries, expected.queries);
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(reply.answers.is_empty());
    reply
}

fn no_reply(client: &UdpSocket) {
    client
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mut packet = [0; 4096];
    assert!(
        matches!(client.recv_from(&mut packet), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    client.set_read_timeout(Some(WAIT)).unwrap();
}

fn reset_trial(after_data: bool) {
    let identity = Identity::new();
    let peer = RawPeer::start(&identity);
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, peer.address);
    std::fs::write(&ca, &identity.ca).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "1");
    let client = udp();
    let prime = query(34401, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    let request = peer.receive("prime.lifecycle.example.");
    assert_eq!(request.connection, 1);
    request.answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);

    let interrupted = query(34402, "reset.lifecycle.example.");
    send(&client, &daemon, &interrupted);
    let request = peer.receive("reset.lifecycle.example.");
    assert_eq!(request.connection, 1);
    if after_data {
        let (witnessed, reset) = request.hold_end(NEW);
        witnessed.blocking_recv().unwrap();
        daemon.sample(&[
            ("active_in_use", 1),
            ("single_flights", 1),
            ("waiters_in_use", 1),
        ]);
        no_reply(&client);
        reset.send(()).unwrap();
    } else {
        request.reset();
    }
    failure(&client, &daemon, &interrupted);
    daemon.sample(&[
        ("active_in_use", 0),
        ("single_flights", 0),
        ("waiters_in_use", 0),
        ("managed_connections_claimed", 0),
    ]);
    peer.idle(1, 1, 0);
    peer.quiet();

    // Only this explicit new caller may resend the failed question. An incomplete
    // HTTP response must not have admitted the valid-looking NEW DNS payload.
    let retried = query(34403, "reset.lifecycle.example.");
    send(&client, &daemon, &retried);
    let request = peer.receive("reset.lifecycle.example.");
    assert_eq!(request.connection, 2);
    request.answer(OLD);
    receive(&client, daemon.listener, &retried, OLD);
    let warm = query(34404, "reset.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, OLD);
    peer.quiet();
    daemon.stop();
    peer.idle(2, 2, 0);
    peer.quiet();
}

#[test]
fn s05_forward_003_doh_reset_after_post_is_not_replayed_automatically() {
    reset_trial(false);
}

#[test]
fn s05_forward_003_doh_reset_after_data_cannot_publish_without_end_stream() {
    reset_trial(true);
}

fn incomplete_post_reset_trial(window: u32) {
    let identity = Identity::new();
    let peer = RawPeer::with_incomplete_post(&identity, window);
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, peer.address);
    std::fs::write(&ca, &identity.ca).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "1");
    let client = udp();
    let prime = query(34701, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    let request = peer.receive("prime.lifecycle.example.");
    assert_eq!(request.connection, 1);
    request.answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);

    let interrupted = query(34702, "partial.lifecycle.example.");
    send(&client, &daemon, &interrupted);
    let partial = peer.partial();
    assert_eq!(partial.connection, 1);
    assert_eq!(partial.wire, vec![0; window as usize]);
    assert!(partial.declared_length > partial.wire.len());
    daemon.sample(&[
        ("active_in_use", 1),
        ("single_flights", 1),
        ("waiters_in_use", 1),
        ("managed_connections_claimed", 1),
    ]);
    peer.posts(2, 1);
    no_reply(&client);
    partial.reset();
    failure(&client, &daemon, &interrupted);
    daemon.sample(&[
        ("active_in_use", 0),
        ("single_flights", 0),
        ("waiters_in_use", 0),
        ("managed_connections_claimed", 0),
    ]);
    peer.idle(1, 1, 0);
    peer.quiet();

    let retried = query(34703, "partial.lifecycle.example.");
    send(&client, &daemon, &retried);
    let request = peer.receive("partial.lifecycle.example.");
    assert_eq!(request.connection, 2);
    request.answer(OLD);
    receive(&client, daemon.listener, &retried, OLD);
    let warm = query(34704, "partial.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, OLD);
    peer.posts(3, 2);
    peer.quiet();
    daemon.stop();
    peer.idle(2, 2, 0);
    peer.posts(3, 2);
    peer.quiet();
}

#[test]
fn s05_forward_003_doh_reset_after_headers_retires_session_without_sending_data() {
    incomplete_post_reset_trial(0);
}

#[test]
fn s05_forward_003_doh_reset_during_flow_controlled_post_retires_session() {
    incomplete_post_reset_trial(1);
}

#[test]
fn s05_forward_003_doh_trust_reload_reauthenticates_the_same_endpoint() {
    let old = Identity::new();
    let new = Identity::new();
    let peer = RawPeer::start(&old);
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, peer.address);
    std::fs::write(&ca, &old.ca).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "1");
    let client = udp();
    let prime = query(34501, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    peer.receive("prime.lifecycle.example.").answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);
    std::fs::write(&ca, &new.ca).unwrap();
    daemon.signal("-HUP");
    daemon.event("tdnsd: forwarding published generation=2");

    let rejected = query(34502, "rejected.lifecycle.example.");
    send(&client, &daemon, &rejected);
    let reply = failure(&client, &daemon, &rejected);
    assert_eq!(
        ede_details(&reply),
        vec![(23, "Upstream TLS certificate rejected".to_owned())]
    );
    peer.idle(2, 1, 1);
    peer.quiet();
    peer.rotate(&new);
    let recovered = query(34503, "recovered.lifecycle.example.");
    send(&client, &daemon, &recovered);
    let request = peer.receive("recovered.lifecycle.example.");
    assert_eq!(request.connection, 3);
    request.answer(NEW);
    receive(&client, daemon.listener, &recovered, NEW);
    let replaced = query(34504, "prime.lifecycle.example.");
    send(&client, &daemon, &replaced);
    let request = peer.receive("prime.lifecycle.example.");
    assert_eq!(request.connection, 3);
    request.answer(NEW);
    receive(&client, daemon.listener, &replaced, NEW);
    daemon.stop();
    peer.idle(3, 2, 1);
    peer.quiet();
}

#[test]
fn s05_forward_003_doh_trust_reload_preserves_old_work_and_queues_reauthentication() {
    let old = Identity::new();
    let new = Identity::new();
    let peer = RawPeer::start(&old);
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, peer.address);
    std::fs::write(&ca, &old.ca).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "2");
    let client = udp();
    let held = query(34601, "held.lifecycle.example.");
    let mut tcp = tcp(&daemon, &held);
    let pending = peer.receive("held.lifecycle.example.");
    assert_eq!(pending.connection, 1);
    std::fs::write(&ca, &new.ca).unwrap();
    peer.rotate(&new);
    daemon.signal("-HUP");
    daemon.event("tdnsd: forwarding published generation=2");

    let current = query(34602, "held.lifecycle.example.");
    send(&client, &daemon, &current);
    daemon.sample(&[
        ("active_in_use", 2),
        ("single_flights", 2),
        ("managed_connections_claimed", 1),
        ("managed_upstream_waiters", 1),
    ]);
    peer.counts(1, 1, 0);
    peer.quiet();
    pending.answer(OLD);
    let mut size = [0; 2];
    tcp.read_exact(&mut size).unwrap();
    let mut packet = vec![0; usize::from(u16::from_be_bytes(size))];
    tcp.read_exact(&mut packet).unwrap();
    check_reply(Message::from_vec(&packet).unwrap(), &held, OLD, 59..=60);
    drop(tcp);
    let request = peer.receive("held.lifecycle.example.");
    assert_eq!(request.connection, 2);
    request.answer(NEW);
    receive(&client, daemon.listener, &current, NEW);
    let warm = query(34603, "held.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, NEW);
    peer.quiet();
    daemon.stop();
    peer.idle(2, 2, 0);
    peer.quiet();
}
