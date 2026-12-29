//! S05-FORWARD-003: peer receipts and resource snapshots across caller and route retirement.
use super::doh_peer::{
    NEW, OLD, Peer, Running, check_reply, config, query, receive, send, tcp, udp,
};
use super::*;

#[test]
fn s05_forward_003_doh_daemon_detached_tcp_caller_keeps_shared_work() {
    let peer = Peer::start();
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, peer.address);
    std::fs::write(&ca, &peer.ca).unwrap();
    let daemon = Running::start(&path, &ca, "1000", "1");
    let client = udp();
    let prime = query(34001, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    let pending = peer.receive("prime.lifecycle.example.");
    let connection = pending.source;
    pending.answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);

    let held = query(34002, "held.lifecycle.example.");
    let tcp = tcp(&daemon, &held);
    let pending = peer.receive("held.lifecycle.example.");
    assert_eq!(pending.source, connection);
    tcp.shutdown(std::net::Shutdown::Both).unwrap();
    drop(tcp);
    // Observe waiter retirement, including the listener deadline, independently
    // of the admitted worker's right to complete and publish its result.
    daemon.sample(&[
        ("waiters_in_use", 0),
        ("active_in_use", 1),
        ("single_flights", 1),
    ]);
    peer.quiet();
    let joined = query(34003, "held.lifecycle.example.");
    send(&client, &daemon, &joined);
    daemon.sample(&[
        ("waiters_in_use", 1),
        ("active_in_use", 1),
        ("single_flights", 1),
    ]);
    peer.quiet();
    pending.answer(OLD);
    receive(&client, daemon.listener, &joined, OLD);
    daemon.sample(&[
        ("waiters_in_use", 0),
        ("active_in_use", 0),
        ("single_flights", 0),
    ]);
    let warm = query(34004, "held.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, OLD);
    peer.quiet();

    let next = query(34005, "next.lifecycle.example.");
    send(&client, &daemon, &next);
    let pending = peer.receive("next.lifecycle.example.");
    assert_eq!(pending.source, connection);
    pending.answer(OLD);
    receive(&client, daemon.listener, &next, OLD);
    daemon.stop();
    peer.closed(1);
    peer.quiet();
}

#[test]
fn s05_forward_003_doh_daemon_reconnects_after_peer_idle_close() {
    let peer = Peer::start();
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, peer.address);
    std::fs::write(&ca, &peer.ca).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "1");
    let client = udp();
    let prime = query(34101, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    peer.receive("prime.lifecycle.example.").answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);
    let cached_at = Instant::now();
    peer.closed(1);
    peer.quiet();

    let next = query(34102, "next.lifecycle.example.");
    send(&client, &daemon, &next);
    peer.receive("next.lifecycle.example.").answer(OLD);
    receive(&client, daemon.listener, &next, OLD);
    assert_eq!(peer.admission.snapshot().connections.admitted, 2);
    let warm = query(34103, "prime.lifecycle.example.");
    send(&client, &daemon, &warm);
    // Two seconds passed while the peer's idle timer retired the old session.
    let mut packet = [0; 4096];
    let (size, source) = client.recv_from(&mut packet).unwrap();
    assert_eq!(source, daemon.listener);
    let reply = Message::from_vec(&packet[..size]).unwrap();
    let elapsed = u32::try_from(cached_at.elapsed().as_secs()).unwrap();
    let remaining = 60_u32.saturating_sub(elapsed);
    check_reply(
        reply,
        &warm,
        OLD,
        remaining.saturating_sub(1)..=remaining.saturating_add(1).min(59),
    );
    peer.quiet();
    daemon.stop();
    peer.closed(2);
    peer.quiet();
}

#[test]
fn s05_forward_003_doh_daemon_reload_isolates_a_held_old_generation() {
    let old = Peer::start();
    let new = Peer::start();
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, old.address);
    std::fs::write(&ca, format!("{}{}", old.ca, new.ca)).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "2");
    let client = udp();
    let prime = query(34201, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    let pending = old.receive("prime.lifecycle.example.");
    let connection = pending.source;
    pending.answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);

    let held = query(34202, "held.lifecycle.example.");
    let mut tcp = tcp(&daemon, &held);
    let pending = old.receive("held.lifecycle.example.");
    assert_eq!(pending.source, connection);
    config(&path, new.address);
    daemon.signal("-HUP");
    daemon.event("tdnsd: forwarding published generation=2");

    let current = query(34203, "held.lifecycle.example.");
    send(&client, &daemon, &current);
    let replacement = new.receive("held.lifecycle.example.");
    let new_connection = replacement.source;
    daemon.sample(&[("active_in_use", 2), ("single_flights", 2)]);
    replacement.answer(NEW);
    receive(&client, daemon.listener, &current, NEW);
    pending.answer(OLD);
    let mut length = [0; 2];
    tcp.read_exact(&mut length).unwrap();
    let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
    tcp.read_exact(&mut packet).unwrap();
    check_reply(Message::from_vec(&packet).unwrap(), &held, OLD, 59..=60);
    drop(tcp);

    let warm = query(34204, "held.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, NEW);
    old.quiet();
    new.quiet();
    let replaced = query(34205, "prime.lifecycle.example.");
    send(&client, &daemon, &replaced);
    let replacement = new.receive("prime.lifecycle.example.");
    assert_eq!(replacement.source, new_connection);
    replacement.answer(NEW);
    receive(&client, daemon.listener, &replaced, NEW);
    daemon.stop();
    old.closed(1);
    new.closed(1);
    old.quiet();
    new.quiet();
}

#[test]
fn s05_forward_003_doh_daemon_reload_keeps_queued_work_after_caller_expiry() {
    let old = Peer::start();
    let new = Peer::start();
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, old.address);
    std::fs::write(&ca, format!("{}{}", old.ca, new.ca)).unwrap();
    let daemon = Running::start(&path, &ca, "1000", "1");
    let client = udp();
    let held = query(34301, "held.lifecycle.example.");
    let tcp = tcp(&daemon, &held);
    let pending = old.receive("held.lifecycle.example.");
    tcp.shutdown(std::net::Shutdown::Both).unwrap();
    drop(tcp);
    daemon.sample(&[("active_in_use", 1), ("waiters_in_use", 0)]);
    config(&path, new.address);
    daemon.signal("-HUP");
    daemon.event("tdnsd: forwarding published generation=2");

    let queued = query(34302, "held.lifecycle.example.");
    send(&client, &daemon, &queued);
    daemon.sample(&[
        ("active_in_use", 1),
        ("queued_in_use", 1),
        ("single_flights", 2),
    ]);
    let mut packet = [0; 4096];
    let (size, source) = client.recv_from(&mut packet).unwrap();
    assert_eq!(source, daemon.listener);
    let expired = Message::from_vec(&packet[..size]).unwrap();
    assert_eq!(expired.metadata.id, queued.metadata.id);
    assert_eq!(expired.queries, queued.queries);
    assert_eq!(expired.metadata.response_code, ResponseCode::ServFail);
    assert!(expired.answers.is_empty());
    assert_eq!(
        ede_details(&expired),
        vec![(0, "Waiting for resolver. Please try again.".to_owned())]
    );
    daemon.sample(&[
        ("active_in_use", 1),
        ("queued_in_use", 1),
        ("waiters_in_use", 0),
        ("single_flights", 2),
    ]);
    new.quiet();
    pending.answer(OLD);
    let replacement = new.receive("held.lifecycle.example.");
    let rejoined = query(34303, "held.lifecycle.example.");
    send(&client, &daemon, &rejoined);
    daemon.sample(&[
        ("active_in_use", 1),
        ("queued_in_use", 0),
        ("waiters_in_use", 1),
        ("single_flights", 1),
    ]);
    new.quiet();
    replacement.answer(NEW);
    receive(&client, daemon.listener, &rejoined, NEW);
    let warm = query(34304, "held.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, NEW);
    old.quiet();
    new.quiet();
    daemon.stop();
    old.closed(1);
    new.closed(1);
    old.quiet();
    new.quiet();
}
