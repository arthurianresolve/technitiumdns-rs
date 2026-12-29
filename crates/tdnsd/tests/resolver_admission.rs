use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn stop(daemon: &mut Daemon) {
    assert!(
        Command::new("kill")
            .args(["-TERM", &daemon.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "daemon exceeded SIGTERM budget");
        thread::sleep(Duration::from_millis(10));
    }
}

fn start(
    peer: SocketAddr,
    active: &str,
    waiters: &str,
    timeout_ms: Option<u64>,
) -> (Daemon, SocketAddr) {
    start_with_stale(peer, active, waiters, timeout_ms, None)
}

fn start_with_stale(
    peer: SocketAddr,
    active: &str,
    waiters: &str,
    timeout_ms: Option<u64>,
    stale_window: Option<u64>,
) -> (Daemon, SocketAddr) {
    let mut command = Command::new(DAEMON);
    command.args([
        "--admin-listen",
        "127.0.0.1:0",
        "--dns-listen",
        "127.0.0.1:0",
        "--upstream-udp",
        &peer.to_string(),
        "--resolver-active",
        active,
        "--resolver-waiters",
        waiters,
    ]);
    if let Some(milliseconds) = timeout_ms {
        command
            .arg("--dns-request-timeout-ms")
            .arg(milliseconds.to_string());
    }
    if let Some(seconds) = stale_window {
        command
            .arg("--serve-stale-seconds")
            .arg(seconds.to_string());
    }
    let child = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut daemon = Daemon(child);
    let stdout = daemon.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let line = BufReader::new(stdout).lines().nth(1).unwrap().unwrap();
        let _ = sender.send(line);
    });
    let listener: SocketAddr = receiver
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .strip_prefix("DNS listening on ")
        .unwrap()
        .parse()
        .unwrap();
    (daemon, listener)
}

/// A one-second shared wait reserves 250 ms for listener reply processing.
fn assert_one_second_shared_deadline(started: Instant) {
    let elapsed_ms = started.elapsed().as_millis();
    assert!(
        (600..=1300).contains(&elapsed_ms),
        "one-second shared wait completed at {elapsed_ms} ms"
    );
}

#[test]
fn s05_admission_001_daemon_one_active_fifty_queued_drop_and_recover() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-reference.json"
    ))
    .unwrap();
    let queue_size = inputs["queue_size"].as_u64().unwrap() as usize;
    assert_eq!(queue_size, 50);
    assert_eq!(reference["trials"][0]["queue_at_capacity"], queue_size);
    assert_eq!(reference["trials"][0]["overflow_had_no_reply"], true);

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, listener) = start(peer.local_addr().unwrap(), "1", "128", None);

    let clients: Vec<UdpSocket> = (0..queue_size + 2)
        .map(|index| {
            let socket = UdpSocket::bind(format!("127.0.0.{}:0", index + 2)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
        })
        .collect();
    let query_for = |index: usize| {
        let mut query = Message::new(
            24201 + u16::try_from(index).unwrap(),
            MessageType::Query,
            OpCode::Query,
        );
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii(format!("held{index}.lab.example.com.")).unwrap(),
            RecordType::A,
        ));
        query
    };
    clients[0]
        .send_to(&query_for(0).to_vec().unwrap(), listener)
        .unwrap();
    let mut buffer = [0; 4096];
    let (size, held_source) = peer.recv_from(&mut buffer).unwrap();
    let held = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(held.queries, query_for(0).queries);

    for (index, client) in clients.iter().enumerate().take(queue_size + 1).skip(1) {
        client
            .send_to(&query_for(index).to_vec().unwrap(), listener)
            .unwrap();
    }
    thread::sleep(Duration::from_millis(100));
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let overflow = &clients[queue_size + 1];
    overflow
        .send_to(&query_for(queue_size + 1).to_vec().unwrap(), listener)
        .unwrap();
    overflow
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    assert!(
        matches!(overflow.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let answer_ip = reference["trials"][0]["retry"]["answer"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let reply = |request: &Message| {
        let mut answer = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        answer.queries.clone_from(&request.queries);
        answer.add_answer(Record::from_rdata(
            request.queries[0].name.clone(),
            inputs["ttl"].as_u64().unwrap() as u32,
            RData::A(A(answer_ip)),
        ));
        answer
    };
    peer.send_to(&reply(&held).to_vec().unwrap(), held_source)
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut observed = HashSet::new();
    for _ in 0..queue_size {
        let (size, source) = peer.recv_from(&mut buffer).unwrap();
        let request = Message::from_vec(&buffer[..size]).unwrap();
        let name = request.queries[0].name.to_ascii();
        assert!(observed.insert(name), "duplicate queued peer request");
        peer.send_to(&reply(&request).to_vec().unwrap(), source)
            .unwrap();
    }
    assert_eq!(
        observed,
        (1..=queue_size)
            .map(|index| format!("held{index}.lab.example.com."))
            .collect()
    );
    for (index, client) in clients.iter().enumerate().take(queue_size + 1) {
        let (size, source) = client.recv_from(&mut buffer).unwrap();
        assert_eq!(source, listener);
        let answer = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(answer.metadata.id, query_for(index).metadata.id);
        assert_eq!(answer.answers[0].data, RData::A(A(answer_ip)));
    }
    assert!(
        matches!(overflow.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    overflow
        .send_to(&query_for(queue_size + 1).to_vec().unwrap(), listener)
        .unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let retry = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(retry.queries, query_for(queue_size + 1).queries);
    peer.send_to(&reply(&retry).to_vec().unwrap(), source)
        .unwrap();
    overflow
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (size, source) = overflow.recv_from(&mut buffer).unwrap();
    assert_eq!(source, listener);
    let recovered = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(recovered.metadata.id, query_for(queue_size + 1).metadata.id);
    assert_eq!(recovered.answers[0].data, RData::A(A(answer_ip)));
    stop(&mut daemon);
}

#[test]
fn s05_admission_002_daemon_waiter_cap_preserves_warm_hits_and_retry() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, listener) = start(peer.local_addr().unwrap(), "2", "1", None);
    let first = UdpSocket::bind("127.0.0.2:0").unwrap();
    let second = UdpSocket::bind("127.0.0.3:0").unwrap();
    for client in [&first, &second] {
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let query = |id, name: &str| {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii(format!("{name}.")).unwrap(),
            RecordType::A,
        ));
        query
    };
    let send_answer = |request: &Message, source, address: &str| {
        let mut answer = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        answer.queries.clone_from(&request.queries);
        answer.add_answer(Record::from_rdata(
            request.queries[0].name.clone(),
            inputs["ttl"].as_u64().unwrap() as u32,
            RData::A(A(address.parse().unwrap())),
        ));
        peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    };
    let warm_name = inputs["warm_name"].as_str().unwrap();
    let warm_query = query(24300, warm_name);
    first
        .send_to(&warm_query.to_vec().unwrap(), listener)
        .unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let prime = Message::from_vec(&buffer[..size]).unwrap();
    send_answer(
        &prime,
        source,
        expected["prime"]["answer"].as_str().unwrap(),
    );
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    assert_eq!(
        Message::from_vec(&buffer[..size]).unwrap().answers[0].data,
        RData::A(A(expected["prime"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );

    let held_query = query(24301, "held0.lab.example.com");
    first
        .send_to(&held_query.to_vec().unwrap(), listener)
        .unwrap();
    let (size, held_source) = peer.recv_from(&mut buffer).unwrap();
    let held = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(held.queries, held_query.queries);
    let warm_repeat = query(24302, warm_name);
    second
        .send_to(&warm_repeat.to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = second.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.id, warm_repeat.metadata.id);
    assert_eq!(
        warm.answers[0].data,
        RData::A(A(expected["warm_at_capacity"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let excluded = query(24303, "waiter-excluded.lab.example.com");
    second
        .send_to(&excluded.to_vec().unwrap(), listener)
        .unwrap();
    second
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    assert!(
        matches!(second.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    send_answer(
        &held,
        held_source,
        expected["retry"]["answer"].as_str().unwrap(),
    );
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    assert_eq!(
        Message::from_vec(&buffer[..size]).unwrap().metadata.id,
        held_query.metadata.id
    );
    second
        .send_to(&excluded.to_vec().unwrap(), listener)
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let retry = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(retry.queries, excluded.queries);
    send_answer(
        &retry,
        source,
        expected["retry"]["answer"].as_str().unwrap(),
    );
    second
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (size, _) = second.recv_from(&mut buffer).unwrap();
    let recovered = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(recovered.metadata.id, excluded.metadata.id);
    assert_eq!(
        recovered.answers[0].data,
        RData::A(A(expected["retry"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    stop(&mut daemon);
}

#[test]
fn s05_admission_001_daemon_udp_and_tcp_waiters_use_one_second_deadlines() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    let client_timeout = inputs["client_timeout_ms"].as_u64().unwrap();
    assert_eq!(client_timeout, 1000);
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, listener) =
        start(peer.local_addr().unwrap(), "1", "128", Some(client_timeout));
    let first = UdpSocket::bind("127.0.0.2:0").unwrap();
    let duplicate = UdpSocket::bind("127.0.0.3:0").unwrap();
    for client in [&first, &duplicate] {
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let mut query = Message::new(24201, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("held0.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let first_at = Instant::now();
    first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.queries, query.queries);

    thread::sleep(Duration::from_millis(200));
    query.metadata.id = expected["duplicate"]["id"].as_u64().unwrap() as u16;
    let duplicate_at = Instant::now();
    duplicate
        .send_to(&query.to_vec().unwrap(), listener)
        .unwrap();
    thread::sleep(Duration::from_millis(200));
    query.metadata.id = expected["tcp_duplicate"]["id"].as_u64().unwrap() as u16;
    let mut tcp = TcpStream::connect_timeout(&listener, Duration::from_secs(2)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let wire = query.to_vec().unwrap();
    let tcp_at = Instant::now();
    tcp.write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
        .unwrap();
    tcp.write_all(&wire).unwrap();

    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let first_reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_waiting_reply(&first_reply, 24201, &expected["duplicate"]);
    assert_one_second_shared_deadline(first_at);
    let (size, _) = duplicate.recv_from(&mut buffer).unwrap();
    let duplicate_reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_waiting_reply(
        &duplicate_reply,
        expected["duplicate"]["id"].as_u64().unwrap() as u16,
        &expected["duplicate"],
    );
    assert_one_second_shared_deadline(duplicate_at);
    let mut prefix = [0; 2];
    tcp.read_exact(&mut prefix).unwrap();
    let mut frame = vec![0; usize::from(u16::from_be_bytes(prefix))];
    tcp.read_exact(&mut frame).unwrap();
    let tcp_reply = Message::from_vec(&frame).unwrap();
    assert_waiting_reply(
        &tcp_reply,
        expected["tcp_duplicate"]["id"].as_u64().unwrap() as u16,
        &expected["tcp_duplicate"],
    );
    assert_one_second_shared_deadline(tcp_at);
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["answer"].as_str().unwrap().parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    thread::sleep(Duration::from_millis(50));
    let warm = UdpSocket::bind("127.0.0.4:0").unwrap();
    warm.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    query.metadata.id = 24300;
    warm.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = warm.recv_from(&mut buffer).unwrap();
    let warm_reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm_reply.metadata.id, query.metadata.id);
    assert_eq!(warm_reply.answers[0].data, answer.answers[0].data);
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    stop(&mut daemon);
}

#[test]
fn s05_sharing_002_daemon_all_expired_callers_still_warm_cache() {
    replay_all_expired(
        include_str!("../../../evidence/s05/resolver-all-expired-inputs.json"),
        include_str!("../../../evidence/s05/resolver-all-expired-reference.json"),
    );
}

#[test]
fn s05_sharing_002_daemon_releases_capacity_for_fresh_lookup_after_all_expire() {
    replay_all_expired(
        include_str!("../../../evidence/s05/resolver-all-expired-recovery-inputs.json"),
        include_str!("../../../evidence/s05/resolver-all-expired-recovery-reference.json"),
    );
}

fn replay_all_expired(inputs_json: &str, reference_json: &str) {
    let inputs: serde_json::Value = serde_json::from_str(inputs_json).unwrap();
    let reference: serde_json::Value = serde_json::from_str(reference_json).unwrap();
    let expected = &reference["trials"][0];
    assert_eq!(expected["worker_pending_after_both_replies"], true);
    let client_timeout = inputs["client_timeout_ms"].as_u64().unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, listener) =
        start(peer.local_addr().unwrap(), "1", "128", Some(client_timeout));
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    for client in [&first, &second] {
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let mut query = Message::new(
        inputs["first_id"].as_u64().unwrap() as u16,
        MessageType::Query,
        OpCode::Query,
    );
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii(format!("{}.", inputs["name"].as_str().unwrap())).unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let first_at = Instant::now();
    first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.queries, query.queries);

    thread::sleep(Duration::from_millis(
        inputs["join_delay_ms"].as_u64().unwrap(),
    ));
    query.metadata.id += 1;
    let second_at = Instant::now();
    second.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    assert_waiting_reply(
        &Message::from_vec(&buffer[..size]).unwrap(),
        inputs["first_id"].as_u64().unwrap() as u16,
        &expected["first"],
    );
    assert_one_second_shared_deadline(first_at);
    let (size, _) = second.recv_from(&mut buffer).unwrap();
    assert_waiting_reply(
        &Message::from_vec(&buffer[..size]).unwrap(),
        query.metadata.id,
        &expected["second"],
    );
    assert_one_second_shared_deadline(second_at);
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["address"].as_str().unwrap().parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    thread::sleep(Duration::from_millis(50));
    query.metadata.id += 1;
    first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        warm.metadata.id,
        expected["warm"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(warm.answers.len(), 1);
    assert_eq!(
        warm.answers[0].data,
        RData::A(A(expected["warm"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    if let Some(name) = inputs["fresh_name"].as_str() {
        let fresh_expected = &expected["fresh"];
        assert_eq!(expected["worker_released_after_reply"], true);
        assert_eq!(expected["fresh_peer_requests"], 1);
        query.metadata.id = fresh_expected["id"].as_u64().unwrap() as u16;
        query.queries.clear();
        query.add_query(Query::query(
            Name::from_ascii(format!("{name}.")).unwrap(),
            RecordType::A,
        ));
        second.send_to(&query.to_vec().unwrap(), listener).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (size, fresh_source) = peer.recv_from(&mut buffer).unwrap();
        let fresh_upstream = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(fresh_upstream.queries, query.queries);
        let mut fresh_answer = Message::new(
            fresh_upstream.metadata.id,
            MessageType::Response,
            fresh_upstream.metadata.op_code,
        );
        fresh_answer.queries.clone_from(&fresh_upstream.queries);
        fresh_answer.add_answer(Record::from_rdata(
            fresh_upstream.queries[0].name.clone(),
            inputs["ttl"].as_u64().unwrap() as u32,
            RData::A(A(inputs["fresh_address"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap())),
        ));
        peer.send_to(&fresh_answer.to_vec().unwrap(), fresh_source)
            .unwrap();
        let (size, _) = second.recv_from(&mut buffer).unwrap();
        let fresh_reply = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(fresh_reply.metadata.id, query.metadata.id);
        assert_eq!(fresh_reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(fresh_reply.answers.len(), 1);
        assert_eq!(
            fresh_reply.answers[0].data,
            RData::A(A(fresh_expected["answer"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap()))
        );
        peer.set_read_timeout(Some(Duration::from_millis(
            inputs["observation_ms"].as_u64().unwrap(),
        )))
        .unwrap();
        assert!(
            matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
        );
    }
    stop(&mut daemon);
}

#[test]
fn s05_sharing_002_daemon_tcp_disconnect_preserves_joined_udp_caller() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-shared-disconnect-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-shared-disconnect-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    assert_eq!(expected["survivor_pending_after_disconnect"], true);
    assert_eq!(expected["worker_pending_after_disconnect"], true);
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, listener) = start(
        peer.local_addr().unwrap(),
        "1",
        "128",
        Some(inputs["client_timeout_ms"].as_u64().unwrap()),
    );
    let survivor = UdpSocket::bind("127.0.0.1:0").unwrap();
    survivor
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut query = Message::new(
        inputs["first_id"].as_u64().unwrap() as u16,
        MessageType::Query,
        OpCode::Query,
    );
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii(format!("{}.", inputs["name"].as_str().unwrap())).unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let wire = query.to_vec().unwrap();
    let mut first = TcpStream::connect_timeout(&listener, Duration::from_secs(2)).unwrap();
    first
        .write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
        .unwrap();
    first.write_all(&wire).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.queries, query.queries);

    query.metadata.id += 1;
    let survivor_at = Instant::now();
    survivor
        .send_to(&query.to_vec().unwrap(), listener)
        .unwrap();
    thread::sleep(Duration::from_millis(
        inputs["join_delay_ms"].as_u64().unwrap(),
    ));
    first.shutdown(std::net::Shutdown::Both).unwrap();
    drop(first);
    thread::sleep(Duration::from_millis(
        inputs["disconnect_observation_ms"].as_u64().unwrap(),
    ));
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["address"].as_str().unwrap().parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let (size, _) = survivor.recv_from(&mut buffer).unwrap();
    let survived = Message::from_vec(&buffer[..size]).unwrap();
    assert!(
        survivor_at.elapsed().as_millis()
            < u128::from(inputs["client_timeout_ms"].as_u64().unwrap())
    );
    assert_eq!(
        survived.metadata.id,
        expected["survivor"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(survived.metadata.response_code, ResponseCode::NoError);
    assert_eq!(survived.answers.len(), 1);
    assert_eq!(
        survived.answers[0].data,
        RData::A(A(expected["survivor"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );

    query.metadata.id += 1;
    survivor
        .send_to(&query.to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = survivor.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        warm.metadata.id,
        expected["warm"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(warm.answers.len(), 1);
    assert_eq!(
        warm.answers[0].data,
        RData::A(A(expected["warm"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    stop(&mut daemon);
}

#[test]
fn s05_sharing_001_daemon_staggered_callers_get_stale_while_one_refresh_continues() {
    replay_stale_sharing(
        include_str!("../../../evidence/s05/resolver-stale-sharing-inputs.json"),
        include_str!("../../../evidence/s05/resolver-stale-sharing-reference.json"),
    );
}

#[test]
fn s05_sharing_001_daemon_ineligible_stale_callers_wait_for_one_fresh_reply() {
    replay_stale_sharing(
        include_str!("../../../evidence/s05/resolver-stale-sharing-ineligible-inputs.json"),
        include_str!("../../../evidence/s05/resolver-stale-sharing-ineligible-reference.json"),
    );
}

fn replay_stale_sharing(inputs_json: &str, reference_json: &str) {
    let inputs: serde_json::Value = serde_json::from_str(inputs_json).unwrap();
    let reference: serde_json::Value = serde_json::from_str(reference_json).unwrap();
    let expected = &reference["trials"][0];
    let ineligible = inputs["ineligible"].as_bool().unwrap_or(false);
    assert_eq!(expected["stale_eligible_before_refresh"], !ineligible);
    if !ineligible {
        assert_eq!(expected["second_pending_at_first_stale"], true);
    }
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, listener) = start_with_stale(
        peer.local_addr().unwrap(),
        "1",
        "128",
        Some(inputs["client_timeout_ms"].as_u64().unwrap()),
        Some(inputs["stale_window"].as_u64().unwrap()),
    );
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    for client in [&first, &second] {
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let mut query = Message::new(
        inputs["first_id"].as_u64().unwrap() as u16,
        MessageType::Query,
        OpCode::Query,
    );
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii(format!("{}.", inputs["name"].as_str().unwrap())).unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let mut buffer = [0; 4096];
    first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let prime_query = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(prime_query.queries, query.queries);
    let reply = |request: &Message, address: &str, ttl: u32| {
        let mut response = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        response.queries.clone_from(&request.queries);
        response.add_answer(Record::from_rdata(
            request.queries[0].name.clone(),
            ttl,
            RData::A(A(address.parse().unwrap())),
        ));
        response.to_vec().unwrap()
    };
    peer.send_to(
        &reply(
            &prime_query,
            inputs["old_address"].as_str().unwrap(),
            inputs["prime_ttl"].as_u64().unwrap() as u32,
        ),
        source,
    )
    .unwrap();
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let prime = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        prime.metadata.id,
        expected["prime"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(prime.answers.len(), 1);
    assert_eq!(
        prime.answers[0].ttl,
        inputs["prime_ttl"].as_u64().unwrap() as u32
    );
    assert_eq!(
        prime.answers[0].data,
        RData::A(A(expected["prime"]["records"][0]["address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    if ineligible {
        thread::sleep(
            Duration::from_secs(
                inputs["prime_ttl"].as_u64().unwrap() + inputs["stale_window"].as_u64().unwrap(),
            ) + Duration::from_millis(100),
        );
    } else {
        thread::sleep(Duration::from_millis(1100));
    }

    query.metadata.id += 1;
    let first_at = Instant::now();
    first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, refresh_source) = peer.recv_from(&mut buffer).unwrap();
    let refresh_query = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(refresh_query.queries, query.queries);
    thread::sleep(Duration::from_millis(
        inputs["join_delay_ms"].as_u64().unwrap(),
    ));
    query.metadata.id += 1;
    let second_at = Instant::now();
    second.send_to(&query.to_vec().unwrap(), listener).unwrap();
    if ineligible {
        let remaining = inputs["release_delay_ms"].as_u64().unwrap()
            - inputs["join_delay_ms"].as_u64().unwrap();
        thread::sleep(Duration::from_millis(remaining));
        for client in [&first, &second] {
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(
                matches!(client.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
            );
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
    } else {
        let (size, _) = first.recv_from(&mut buffer).unwrap();
        let first_stale = Message::from_vec(&buffer[..size]).unwrap();
        assert_stale_a(&first_stale, &expected["first"]);
        assert!((450..=1300).contains(&first_at.elapsed().as_millis()));
        second
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(
            matches!(second.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
        );
        second
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (size, _) = second.recv_from(&mut buffer).unwrap();
        let second_stale = Message::from_vec(&buffer[..size]).unwrap();
        assert_stale_a(&second_stale, &expected["second"]);
        assert!((450..=1300).contains(&second_at.elapsed().as_millis()));
    }
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    peer.send_to(
        &reply(
            &refresh_query,
            inputs["new_address"].as_str().unwrap(),
            inputs["refresh_ttl"].as_u64().unwrap() as u32,
        ),
        refresh_source,
    )
    .unwrap();
    if ineligible {
        for (client, phase, started) in
            [(&first, "first", first_at), (&second, "second", second_at)]
        {
            let (size, _) = client.recv_from(&mut buffer).unwrap();
            let fresh = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(
                fresh.metadata.id,
                expected[phase]["id"].as_u64().unwrap() as u16
            );
            assert_eq!(fresh.metadata.response_code, ResponseCode::NoError);
            assert_eq!(fresh.answers.len(), 1);
            assert_eq!(
                fresh.answers[0].ttl,
                expected[phase]["records"][0]["ttl"].as_u64().unwrap() as u32
            );
            assert_eq!(
                fresh.answers[0].data,
                RData::A(A(expected[phase]["records"][0]["address"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap()))
            );
            assert!(
                fresh
                    .edns
                    .as_ref()
                    .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
                    .is_none()
            );
            assert!(
                started.elapsed().as_millis()
                    < u128::from(inputs["client_timeout_ms"].as_u64().unwrap())
            );
        }
    }
    thread::sleep(Duration::from_millis(50));
    query.metadata.id += 1;
    first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        warm.metadata.id,
        expected["warm"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(warm.answers.len(), 1);
    assert_eq!(
        warm.answers[0].ttl,
        expected["warm"]["records"][0]["ttl"].as_u64().unwrap() as u32
    );
    assert_eq!(
        warm.answers[0].data,
        RData::A(A(expected["warm"]["records"][0]["address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    assert!(
        warm.edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
            .is_none()
    );
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    stop(&mut daemon);
}

fn assert_stale_a(reply: &Message, expected: &serde_json::Value) {
    assert_eq!(reply.metadata.id, expected["id"].as_u64().unwrap() as u16);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(
        reply.answers[0].ttl,
        expected["records"][0]["ttl"].as_u64().unwrap() as u32
    );
    assert_eq!(
        reply.answers[0].data,
        RData::A(A(expected["records"][0]["address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    let Some(EdnsOption::Unknown(15, ede)) = reply
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
    else {
        panic!("stale-sharing response lost EDE");
    };
    assert_eq!(
        u64::from(u16::from_be_bytes([ede[0], ede[1]])),
        expected["ede"][0]["code"]
    );
    assert_eq!(
        std::str::from_utf8(&ede[2..]).unwrap(),
        expected["ede"][0]["text"]
    );
}

fn assert_waiting_reply(reply: &Message, id: u16, expected: &serde_json::Value) {
    assert_eq!(reply.metadata.id, id);
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(reply.answers.is_empty());
    let Some(EdnsOption::Unknown(15, ede)) = reply
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
    else {
        panic!("client wait timeout lost EDE");
    };
    assert_eq!(
        u64::from(u16::from_be_bytes([ede[0], ede[1]])),
        expected["ede"][0]["code"]
    );
    assert_eq!(
        std::str::from_utf8(&ede[2..]).unwrap(),
        expected["ede"][0]["text"]
    );
}

#[test]
fn s05_admission_001_combined_one_second_full_queue_schedule() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    let queue_size = inputs["queue_size"].as_u64().unwrap() as usize;
    let timeout_ms = inputs["client_timeout_ms"].as_u64().unwrap();
    assert_eq!((queue_size, timeout_ms), (50, 1000));
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, listener) = start(peer.local_addr().unwrap(), "1", "128", Some(timeout_ms));
    let clients: Vec<UdpSocket> = (0..queue_size + 1)
        .map(|index| {
            let socket = UdpSocket::bind(format!("127.0.0.{}:0", index + 2)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
        })
        .collect();
    let warm = UdpSocket::bind("127.0.0.53:0").unwrap();
    let duplicate = UdpSocket::bind("127.0.0.54:0").unwrap();
    let overflow = UdpSocket::bind("127.0.0.55:0").unwrap();
    for socket in [&warm, &duplicate, &overflow] {
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let make_query = |id: u16, name: String| {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        let mut edns = Edns::new();
        edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
        query.set_edns(edns);
        query
    };
    let answer = |request: &Message, address: &str| {
        let mut reply = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        reply.queries.clone_from(&request.queries);
        reply.add_answer(Record::from_rdata(
            request.queries[0].name.clone(),
            inputs["ttl"].as_u64().unwrap() as u32,
            RData::A(A(address.parse().unwrap())),
        ));
        reply
    };
    let warm_name = format!("{}.", inputs["warm_name"].as_str().unwrap());
    let prime = make_query(
        expected["prime"]["id"].as_u64().unwrap() as u16,
        warm_name.clone(),
    );
    warm.send_to(&prime.to_vec().unwrap(), listener).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream_prime = Message::from_vec(&buffer[..size]).unwrap();
    peer.send_to(
        &answer(
            &upstream_prime,
            expected["prime"]["answer"].as_str().unwrap(),
        )
        .to_vec()
        .unwrap(),
        source,
    )
    .unwrap();
    let (size, _) = warm.recv_from(&mut buffer).unwrap();
    let primed = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        primed.answers[0].data,
        RData::A(A(expected["prime"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );

    let first_id = inputs["first_id"].as_u64().unwrap() as u16 + 1;
    let held = make_query(first_id, "held0.lab.example.com.".into());
    clients[0]
        .send_to(&held.to_vec().unwrap(), listener)
        .unwrap();
    let (size, held_source) = peer.recv_from(&mut buffer).unwrap();
    let upstream_held = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream_held.queries, held.queries);
    for (index, client) in clients.iter().enumerate().take(queue_size + 1).skip(1) {
        let query = make_query(
            first_id + index as u16,
            format!("held{index}.lab.example.com."),
        );
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    }
    thread::sleep(Duration::from_millis(100));
    let warm_at_capacity = make_query(
        expected["warm_at_capacity"]["id"].as_u64().unwrap() as u16,
        warm_name,
    );
    warm.send_to(&warm_at_capacity.to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = warm.recv_from(&mut buffer).unwrap();
    let warm_reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm_reply.metadata.id, warm_at_capacity.metadata.id);
    assert_eq!(warm_reply.answers[0].data, primed.answers[0].data);
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let udp_same = make_query(
        expected["duplicate"]["id"].as_u64().unwrap() as u16,
        "held0.lab.example.com.".into(),
    );
    duplicate
        .send_to(&udp_same.to_vec().unwrap(), listener)
        .unwrap();
    let tcp_same = make_query(
        expected["tcp_duplicate"]["id"].as_u64().unwrap() as u16,
        "held0.lab.example.com.".into(),
    );
    let mut tcp = TcpStream::connect_timeout(&listener, Duration::from_secs(2)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let wire = tcp_same.to_vec().unwrap();
    tcp.write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
        .unwrap();
    tcp.write_all(&wire).unwrap();
    let overflow_query = make_query(
        first_id + queue_size as u16 + 1,
        format!("held{}.lab.example.com.", queue_size + 1),
    );
    overflow
        .send_to(&overflow_query.to_vec().unwrap(), listener)
        .unwrap();
    overflow
        .set_read_timeout(Some(Duration::from_millis(
            inputs["drop_observation_ms"].as_u64().unwrap(),
        )))
        .unwrap();
    let observation = Instant::now();
    assert!(
        matches!(overflow.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    assert!(
        observation.elapsed()
            >= Duration::from_millis(inputs["drop_observation_ms"].as_u64().unwrap())
    );
    let (size, _) = clients[0].recv_from(&mut buffer).unwrap();
    let first_reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_waiting_reply(&first_reply, first_id, &expected["duplicate"]);
    for (index, client) in clients.iter().enumerate().take(queue_size + 1).skip(1) {
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let reply = Message::from_vec(&buffer[..size]).unwrap();
        assert_waiting_reply(&reply, first_id + index as u16, &expected["duplicate"]);
    }
    let (size, _) = duplicate.recv_from(&mut buffer).unwrap();
    let duplicate_reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_waiting_reply(
        &duplicate_reply,
        udp_same.metadata.id,
        &expected["duplicate"],
    );
    let mut prefix = [0; 2];
    tcp.read_exact(&mut prefix).unwrap();
    let mut frame = vec![0; usize::from(u16::from_be_bytes(prefix))];
    tcp.read_exact(&mut frame).unwrap();
    assert_waiting_reply(
        &Message::from_vec(&frame).unwrap(),
        tcp_same.metadata.id,
        &expected["tcp_duplicate"],
    );
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    peer.send_to(
        &answer(&upstream_held, inputs["answer"].as_str().unwrap())
            .to_vec()
            .unwrap(),
        held_source,
    )
    .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut seen = HashSet::new();
    for _ in 0..queue_size {
        let (size, source) = peer.recv_from(&mut buffer).unwrap();
        let request = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(
            source.ip().to_string(),
            expected["drained_peer"][0]["source"]
        );
        assert!(request.metadata.recursion_desired);
        assert!(!request.metadata.checking_disabled);
        assert!(
            request
                .edns
                .as_ref()
                .is_some_and(|edns| !edns.flags().dnssec_ok && edns.max_payload() == 1232)
        );
        assert!(seen.insert(request.queries[0].name.to_ascii()));
        peer.send_to(
            &answer(&request, inputs["answer"].as_str().unwrap())
                .to_vec()
                .unwrap(),
            source,
        )
        .unwrap();
    }
    assert_eq!(
        seen,
        expected["drained_peer"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| format!("{}.", row["name"].as_str().unwrap()))
            .collect()
    );
    let retry = make_query(
        expected["retry"]["id"].as_u64().unwrap() as u16,
        format!("held{}.lab.example.com.", queue_size + 1),
    );
    overflow
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    overflow
        .send_to(&retry.to_vec().unwrap(), listener)
        .unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream_retry = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream_retry.queries, retry.queries);
    peer.send_to(
        &answer(
            &upstream_retry,
            expected["retry"]["answer"].as_str().unwrap(),
        )
        .to_vec()
        .unwrap(),
        source,
    )
    .unwrap();
    let (size, _) = overflow.recv_from(&mut buffer).unwrap();
    let recovered = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(recovered.metadata.id, retry.metadata.id);
    assert_eq!(
        recovered.answers[0].data,
        RData::A(A(expected["retry"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    stop(&mut daemon);
}

#[test]
fn s05_admission_001_default_per_peer_ingress_cap_precedes_work_queue() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-inputs.json"
    ))
    .unwrap();
    let original: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-admission-reference.json"
    ))
    .unwrap();
    assert!(original["trials"][0]["queue_at_capacity"].as_u64().unwrap() > 16);
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, listener) = start(peer.local_addr().unwrap(), "1", "128", None);
    let clients: Vec<UdpSocket> = (0..17)
        .map(|_| {
            let socket = UdpSocket::bind("127.0.0.31:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
        })
        .collect();
    let make_query = |index: usize| {
        let mut query = Message::new(24400 + index as u16, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii(format!("ingress{index}.lab.example.com.")).unwrap(),
            RecordType::A,
        ));
        query
    };
    clients[0]
        .send_to(&make_query(0).to_vec().unwrap(), listener)
        .unwrap();
    let mut buffer = [0; 4096];
    let (size, held_source) = peer.recv_from(&mut buffer).unwrap();
    let held = Message::from_vec(&buffer[..size]).unwrap();
    for (index, client) in clients.iter().enumerate().skip(1) {
        client
            .send_to(&make_query(index).to_vec().unwrap(), listener)
            .unwrap();
    }
    thread::sleep(Duration::from_millis(100));
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    let answer_ip = inputs["answer"].as_str().unwrap().parse().unwrap();
    let answer = |request: &Message| {
        let mut response = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        response.queries.clone_from(&request.queries);
        response.add_answer(Record::from_rdata(
            request.queries[0].name.clone(),
            inputs["ttl"].as_u64().unwrap() as u32,
            RData::A(A(answer_ip)),
        ));
        response.to_vec().unwrap()
    };
    peer.send_to(&answer(&held), held_source).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut reached_peer = HashSet::new();
    for _ in 0..15 {
        let (size, source) = peer.recv_from(&mut buffer).unwrap();
        let request = Message::from_vec(&buffer[..size]).unwrap();
        assert!(reached_peer.insert(request.queries[0].name.to_ascii()));
        peer.send_to(&answer(&request), source).unwrap();
    }
    assert_eq!(reached_peer.len(), 15);
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    let mut missing = None;
    for (index, client) in clients.iter().enumerate() {
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        match client.recv_from(&mut buffer) {
            Ok((size, source)) => {
                assert_eq!(source, listener);
                let reply = Message::from_vec(&buffer[..size]).unwrap();
                assert_eq!(reply.metadata.id, make_query(index).metadata.id);
                assert_eq!(reply.answers[0].data, RData::A(A(answer_ip)));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                assert!(missing.replace(index).is_none());
            }
            Err(error) => panic!("client observer failed: {error}"),
        }
    }
    let missing = missing.expect("default ingress limit admitted all 17 clients");
    clients[missing]
        .send_to(&make_query(missing).to_vec().unwrap(), listener)
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let retry = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(retry.queries, make_query(missing).queries);
    peer.send_to(&answer(&retry), source).unwrap();
    clients[missing]
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (size, _) = clients[missing].recv_from(&mut buffer).unwrap();
    assert_eq!(
        Message::from_vec(&buffer[..size]).unwrap().answers[0].data,
        RData::A(A(answer_ip))
    );
    stop(&mut daemon);
}
