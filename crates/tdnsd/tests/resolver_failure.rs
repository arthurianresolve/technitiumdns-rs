//! S05-FAILURE-001: observe cold failure caching through the daemon route.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use serde_json::{Value, json};

struct Daemon {
    process: Child,
    directory: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn start(peer: SocketAddr, limits: Value) -> (Daemon, SocketAddr) {
    start_with_validation(peer, limits, false)
}

fn start_with_validation(peer: SocketAddr, limits: Value, validate: bool) -> (Daemon, SocketAddr) {
    start_with_clients(peer, limits, validate, "127.0.0.1/32", "udp")
}

fn start_with_clients(
    peer: SocketAddr,
    limits: Value,
    validate: bool,
    clients: &str,
    mode: &str,
) -> (Daemon, SocketAddr) {
    let directory = std::env::temp_dir().join(format!(
        "tdns-resolver-failure-{}-{}",
        std::process::id(),
        peer.port()
    ));
    fs::create_dir(&directory).unwrap();
    let config = json!({
        "views": [{"clients":clients, "default":{
            "mode":mode, "address":peer.to_string(), "validate":validate
        }}],
        "limits":limits
    });
    let path = directory.join("resolver.json");
    fs::write(&path, config.to_string()).unwrap();
    let mut process = Command::new(env!("CARGO_BIN_EXE_tdnsd"))
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
        ])
        .arg("--resolver-config")
        .arg(path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let output = process.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let ready = BufReader::new(output)
            .lines()
            .map_while(Result::ok)
            .find_map(|line| line.strip_prefix("DNS listening on ").map(str::to_owned));
        let _ = sender.send(ready);
    });
    let listener = receiver
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();
    (Daemon { process, directory }, listener)
}

fn query(id: u16, name: &str) -> Message {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    message.set_edns(edns);
    message
}

fn assert_upstream_failure(reply: &Message, id: u16, name: &str, expected_ede: &[(u16, String)]) {
    assert_eq!(reply.metadata.id, id);
    assert_eq!(reply.queries, query(id, name).queries);
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(reply.metadata.recursion_desired);
    assert!(reply.metadata.recursion_available);
    assert!(reply.answers.is_empty());
    let ede = reply
        .edns
        .as_ref()
        .into_iter()
        .flat_map(|edns| edns.options().get_all(EdnsCode::Unknown(15)))
        .map(|option| match option {
            EdnsOption::Unknown(15, data) if data.len() >= 2 => (
                u16::from_be_bytes([data[0], data[1]]),
                String::from_utf8(data[2..].to_vec()).unwrap(),
            ),
            _ => panic!("unexpected EDE option"),
        })
        .collect::<Vec<_>>();
    assert_eq!(ede, expected_ede);
}

fn receive(socket: &UdpSocket, source: SocketAddr) -> Message {
    let mut bytes = [0; 4096];
    let (size, actual) = socket.recv_from(&mut bytes).unwrap();
    assert_eq!(actual, source);
    Message::from_vec(&bytes[..size]).unwrap()
}

fn answer(peer: &UdpSocket, request: &Message, client: SocketAddr, address: A) {
    let mut response = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    response.queries.clone_from(&request.queries);
    response.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        60,
        RData::A(address),
    ));
    peer.send_to(&response.to_vec().unwrap(), client).unwrap();
}

fn fail(peer: &UdpSocket, request: &Message, client: SocketAddr) {
    let mut response = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    response.queries.clone_from(&request.queries);
    response.metadata.response_code = ResponseCode::ServFail;
    peer.send_to(&response.to_vec().unwrap(), client).unwrap();
}

fn no_peer_packet(peer: &UdpSocket) {
    let mut bytes = [0; 4096];
    assert!(matches!(
        peer.recv_from(&mut bytes),
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
    ));
}

fn assert_no_ecs(message: &Message) {
    assert!(
        message
            .edns
            .as_ref()
            .is_none_or(|edns| edns.options().get(EdnsCode::Subnet).is_none())
    );
}

fn unsolicited_answer(outbound: &Message) -> Message {
    let mut response = Message::new(
        outbound.metadata.id,
        MessageType::Response,
        outbound.metadata.op_code,
    );
    response.metadata.recursion_desired = outbound.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.queries.clone_from(&outbound.queries);
    response.add_answer(Record::from_rdata(
        outbound.queries[0].name.clone(),
        60,
        RData::A(A::new(192, 0, 2, 10)),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            24,
            24,
        )));
    response.set_edns(edns);
    response
}

#[test]
fn s05_ecs_001_native_rejects_unsolicited_peer_ecs_before_global_cache() {
    const NAME: &str = "unsolicited-ecs.lab.example.com.";
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (_daemon, listener) = start_with_clients(
        peer.local_addr().unwrap(),
        json!({"worker_ms":4000,"client_ms":2500,"failure_secs":1}),
        false,
        "127.0.0.0/8",
        "udp",
    );
    let first_client = UdpSocket::bind("127.0.0.31:0").unwrap();
    let second_client = UdpSocket::bind("127.0.0.32:0").unwrap();
    first_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    second_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    first_client
        .send_to(&query(42001, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let mut bytes = [0; 4096];
    let (size, source) = peer.recv_from(&mut bytes).unwrap();
    let outbound = Message::from_vec(&bytes[..size]).unwrap();
    assert_no_ecs(&outbound);
    peer.send_to(&unsolicited_answer(&outbound).to_vec().unwrap(), source)
        .unwrap();
    let first = receive(&first_client, listener);
    assert_upstream_failure(&first, 42001, NAME, &[]);
    second_client
        .send_to(&query(42002, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let second = receive(&second_client, listener);
    assert_upstream_failure(&second, 42002, NAME, &[]);
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    no_peer_packet(&peer);

    thread::sleep(Duration::from_millis(1050));
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    second_client
        .send_to(&query(42003, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let (size, source) = peer.recv_from(&mut bytes).unwrap();
    let fresh_query = Message::from_vec(&bytes[..size]).unwrap();
    answer(&peer, &fresh_query, source, A::new(192, 0, 2, 20));
    let fresh = receive(&second_client, listener);
    assert_eq!(fresh.metadata.response_code, ResponseCode::NoError);
    assert_eq!(fresh.answers[0].data, RData::A(A::new(192, 0, 2, 20)));
    first_client
        .send_to(&query(42004, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let warm = receive(&first_client, listener);
    assert_eq!(warm.answers[0].data, fresh.answers[0].data);
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    no_peer_packet(&peer);
}

#[test]
fn s05_ecs_001_native_tcp_rejects_unsolicited_peer_ecs_before_global_cache() {
    const NAME: &str = "unsolicited-ecs.lab.example.com.";
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_address = peer.local_addr().unwrap();
    peer.set_nonblocking(true).unwrap();
    let (observed_tx, observed_rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut streams = Vec::<TcpStream>::new();
        let mut requests = 0;
        let until = Instant::now() + Duration::from_secs(5);
        while requests < 2 {
            loop {
                match peer.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(true).unwrap();
                        streams.push(stream);
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => panic!("TCP peer accept: {error}"),
                }
            }
            let mut index = 0;
            while index < streams.len() {
                let mut prefix = [0; 2];
                match streams[index].peek(&mut prefix) {
                    Ok(0) => {
                        streams.swap_remove(index);
                        continue;
                    }
                    Ok(1) => {}
                    Ok(_) => {
                        let stream = &mut streams[index];
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        stream.read_exact(&mut prefix).unwrap();
                        let mut frame = vec![0; usize::from(u16::from_be_bytes(prefix))];
                        stream.read_exact(&mut frame).unwrap();
                        let query = Message::from_vec(&frame).unwrap();
                        assert_no_ecs(&query);
                        requests += 1;
                        let response = if requests == 1 {
                            unsolicited_answer(&query)
                        } else {
                            let mut plain = Message::new(
                                query.metadata.id,
                                MessageType::Response,
                                query.metadata.op_code,
                            );
                            plain.metadata.recursion_desired = query.metadata.recursion_desired;
                            plain.metadata.recursion_available = true;
                            plain.queries.clone_from(&query.queries);
                            plain.add_answer(Record::from_rdata(
                                query.queries[0].name.clone(),
                                60,
                                RData::A(A::new(192, 0, 2, 20)),
                            ));
                            plain
                        };
                        let bytes = response.to_vec().unwrap();
                        stream
                            .write_all(&u16::try_from(bytes.len()).unwrap().to_be_bytes())
                            .unwrap();
                        stream.write_all(&bytes).unwrap();
                        stream.set_nonblocking(true).unwrap();
                        observed_tx.send(query).unwrap();
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                    Err(error) => panic!("TCP peer peek: {error}"),
                }
                index += 1;
            }
            assert!(
                Instant::now() < until,
                "TCP peer received fewer than two queries"
            );
            thread::sleep(Duration::from_millis(5));
        }
    });
    let (_daemon, listener) = start_with_clients(
        peer_address,
        json!({"worker_ms":4000,"client_ms":2500,"failure_secs":1}),
        false,
        "127.0.0.0/8",
        "tcp",
    );
    let first_client = UdpSocket::bind("127.0.0.31:0").unwrap();
    let second_client = UdpSocket::bind("127.0.0.32:0").unwrap();
    for client in [&first_client, &second_client] {
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    first_client
        .send_to(&query(42101, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let first_peer = observed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(first_peer.queries, query(42101, NAME).queries);
    let first = receive(&first_client, listener);
    assert_upstream_failure(&first, 42101, NAME, &[]);
    second_client
        .send_to(&query(42102, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let second = receive(&second_client, listener);
    assert_upstream_failure(&second, 42102, NAME, &[]);
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));

    thread::sleep(Duration::from_millis(1050));
    assert!(matches!(
        observed_rx.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    second_client
        .send_to(&query(42103, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let fresh_peer = observed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(fresh_peer.queries, first_peer.queries);
    let fresh = receive(&second_client, listener);
    assert_eq!(fresh.metadata.response_code, ResponseCode::NoError);
    assert_eq!(fresh.answers[0].data, RData::A(A::new(192, 0, 2, 20)));
    worker.join().unwrap();
    first_client
        .send_to(&query(42104, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let warm = receive(&first_client, listener);
    assert_eq!(warm.answers[0].data, fresh.answers[0].data);
}

#[test]
fn s05_failure_001_daemon_suppresses_cold_failure_and_recovers_after_expiry() {
    const FAILED: &str = "failed.lab.example.com.";
    const OTHER: &str = "other.lab.example.com.";
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (daemon, listener) = start(
        peer.local_addr().unwrap(),
        json!({"workers":1,"queue":0,"waiters":2,"worker_ms":250,
               "client_ms":1000,"failure_secs":1}),
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    client
        .send_to(&query(1001, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let mut bytes = [0; 4096];
    let (size, _) = peer.recv_from(&mut bytes).unwrap();
    assert_eq!(
        Message::from_vec(&bytes[..size]).unwrap().queries,
        query(1001, FAILED).queries
    );
    let failed = receive(&client, listener);
    let timeout_ede = vec![
        (22, format!("Request timed out for {FAILED} A IN")),
        (13, format!("{FAILED} A IN")),
    ];
    assert_upstream_failure(&failed, 1001, FAILED, &timeout_ede);

    client
        .send_to(&query(1002, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let cached = receive(&client, listener);
    assert_upstream_failure(&cached, 1002, FAILED, &timeout_ede);
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    no_peer_packet(&peer);

    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    client
        .send_to(&query(1003, OTHER).to_vec().unwrap(), listener)
        .unwrap();
    let (size, source) = peer.recv_from(&mut bytes).unwrap();
    let other = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(other.queries, query(1003, OTHER).queries);
    answer(&peer, &other, source, A::new(192, 0, 2, 9));
    let other_reply = receive(&client, listener);
    assert_eq!(other_reply.metadata.id, 1003);
    assert_eq!(other_reply.queries, query(1003, OTHER).queries);
    assert_eq!(other_reply.metadata.response_code, ResponseCode::NoError);

    thread::sleep(Duration::from_millis(1050));
    client
        .send_to(&query(1004, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let (size, source) = peer.recv_from(&mut bytes).unwrap();
    let recovered = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(recovered.queries, query(1004, FAILED).queries);
    answer(&peer, &recovered, source, A::new(192, 0, 2, 9));
    let fresh = receive(&client, listener);
    assert_eq!(fresh.metadata.id, 1004);
    assert_eq!(fresh.queries, query(1004, FAILED).queries);
    assert_eq!(fresh.metadata.response_code, ResponseCode::NoError);
    assert_eq!(fresh.answers[0].data, RData::A(A::new(192, 0, 2, 9)));

    client
        .send_to(&query(1005, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let warm = receive(&client, listener);
    assert_eq!(warm.metadata.id, 1005);
    assert_eq!(warm.queries, query(1005, FAILED).queries);
    assert_eq!(warm.answers[0].data, fresh.answers[0].data);
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    no_peer_packet(&peer);
    drop(daemon);
}

#[test]
fn s05_failure_001_cold_servfail_matches_reference_peer_and_expiry() {
    const FAILED: &str = "failed.lab.example.com.";
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (_daemon, listener) = start(
        peer.local_addr().unwrap(),
        json!({"workers":1,"queue":0,"waiters":2,"worker_ms":1500,"client_ms":1000}),
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut bytes = [0; 4096];

    client
        .send_to(&query(54100, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let (size, source) = peer.recv_from(&mut bytes).unwrap();
    let request = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(request.queries, query(54100, FAILED).queries);
    fail(&peer, &request, source);
    let first = receive(&client, listener);
    let expected_ede = vec![
        (
            22,
            format!(
                "{} returned RCODE=ServerFailure for {FAILED} A IN",
                peer.local_addr().unwrap()
            ),
        ),
        (13, format!("{FAILED} A IN")),
    ];
    assert_upstream_failure(&first, 54100, FAILED, &expected_ede);

    client
        .send_to(&query(54101, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let warm = receive(&client, listener);
    assert_upstream_failure(&warm, 54101, FAILED, &expected_ede);
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    no_peer_packet(&peer);

    thread::sleep(Duration::from_millis(11250));
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    client
        .send_to(&query(54102, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let (size, source) = peer.recv_from(&mut bytes).unwrap();
    let request = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(request.queries, query(54102, FAILED).queries);
    answer(&peer, &request, source, A::new(192, 0, 2, 9));
    let recovered = receive(&client, listener);
    assert_eq!(recovered.metadata.id, 54102);
    assert_eq!(recovered.queries, query(54102, FAILED).queries);
    assert_eq!(recovered.metadata.response_code, ResponseCode::NoError);
    assert_eq!(recovered.answers.len(), 1);
    assert_eq!(recovered.answers[0].ttl, 60);
    assert_eq!(recovered.answers[0].data, RData::A(A::new(192, 0, 2, 9)));
}

#[test]
fn s05_failure_001_cold_timeout_keeps_typed_failure_until_expiry() {
    const FAILED: &str = "timed-out.lab.example.com.";
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let (_daemon, listener) = start(
        peer.local_addr().unwrap(),
        json!({"workers":1,"queue":0,"waiters":2,"worker_ms":2200,"client_ms":2900}),
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(6)))
        .unwrap();

    client
        .send_to(&query(54200, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let first_client = client.try_clone().unwrap();
    let first_reply = thread::spawn(move || receive(&first_client, listener));
    let mut first_peer_count = 0;
    let mut bytes = [0; 4096];
    while !first_reply.is_finished() {
        match peer.recv_from(&mut bytes) {
            Ok((size, _)) => {
                let request = Message::from_vec(&bytes[..size]).unwrap();
                assert_eq!(request.queries, query(54200, FAILED).queries);
                first_peer_count += 1;
            }
            Err(error) if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
            Err(error) => panic!("timeout trial peer read failed: {error}"),
        }
    }
    let first = first_reply.join().unwrap();
    assert!(first_peer_count > 0);
    let expected_ede = vec![
        (22, format!("Request timed out for {FAILED} A IN")),
        (13, format!("{FAILED} A IN")),
    ];
    assert_upstream_failure(&first, 54200, FAILED, &expected_ede);

    client
        .send_to(&query(54201, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let warm = receive(&client, listener);
    assert_upstream_failure(&warm, 54201, FAILED, &expected_ede);
    no_peer_packet(&peer);

    thread::sleep(Duration::from_millis(11250));
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    client
        .send_to(&query(54202, FAILED).to_vec().unwrap(), listener)
        .unwrap();
    let (size, source) = peer.recv_from(&mut bytes).unwrap();
    let request = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(request.queries, query(54202, FAILED).queries);
    answer(&peer, &request, source, A::new(192, 0, 2, 19));
    let recovered = receive(&client, listener);
    assert_eq!(recovered.metadata.id, 54202);
    assert_eq!(recovered.queries, query(54202, FAILED).queries);
    assert_eq!(recovered.metadata.response_code, ResponseCode::NoError);
    assert_eq!(recovered.answers.len(), 1);
    assert_eq!(recovered.answers[0].ttl, 60);
    assert_eq!(recovered.answers[0].data, RData::A(A::new(192, 0, 2, 19)));
    assert!(
        recovered
            .edns
            .as_ref()
            .is_none_or(|edns| edns.options().get(EdnsCode::Unknown(15)).is_none())
    );
}

#[test]
fn s05_failure_001_edns_timeout_plain_retry_is_warm_for_do_zero() {
    const NAME: &str = "fallback.lab.example.com.";
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (_daemon, listener) = start(
        peer.local_addr().unwrap(),
        json!({"workers":1,"queue":0,"waiters":2,"worker_ms":2500,"client_ms":2900}),
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .send_to(&query(54300, NAME).to_vec().unwrap(), listener)
        .unwrap();

    let mut bytes = [0; 4096];
    let (size, _) = peer.recv_from(&mut bytes).unwrap();
    let first = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(first.queries, query(54300, NAME).queries);
    assert!(
        first
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok)
    );

    let (size, source) = peer.recv_from(&mut bytes).unwrap();
    let plain = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(plain.queries, first.queries);
    // Each Hickory upstream exchange gets a fresh random transaction ID.
    // The pinned original reused its first ID; both replies are correlated.
    assert!(plain.edns.is_none());
    answer(&peer, &plain, source, A::new(192, 0, 2, 29));

    let cold = receive(&client, listener);
    assert_eq!(cold.metadata.id, 54300);
    assert_eq!(cold.metadata.response_code, ResponseCode::NoError);
    assert_eq!(cold.answers.len(), 1);
    assert_eq!(cold.answers[0].ttl, 60);
    assert_eq!(cold.answers[0].data, RData::A(A::new(192, 0, 2, 29)));

    client
        .send_to(&query(54301, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let warm = receive(&client, listener);
    assert_eq!(warm.metadata.id, 54301);
    assert_eq!(warm.metadata.response_code, ResponseCode::NoError);
    assert_eq!(warm.answers.len(), 1);
    assert_eq!(warm.answers[0].ttl, 60);
    assert_eq!(warm.answers[0].data, RData::A(A::new(192, 0, 2, 29)));
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    no_peer_packet(&peer);
}

#[test]
fn s05_failure_001_late_plain_reply_keeps_complete_cache_entry() {
    const NAME: &str = "late-plain.lab.example.com.";
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (_daemon, listener) = start(
        peer.local_addr().unwrap(),
        json!({"workers":2,"queue":0,"waiters":4,"entries":1,
               "worker_ms":4000,"client_ms":2900}),
    );
    let plain_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let do_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    for client in [&plain_client, &do_client] {
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let mut do_query = query(54303, NAME);
    do_query.edns.as_mut().unwrap().set_dnssec_ok(true);
    plain_client
        .send_to(&query(54302, NAME).to_vec().unwrap(), listener)
        .unwrap();

    let mut bytes = [0; 4096];
    let (size, _) = peer.recv_from(&mut bytes).unwrap();
    let first = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(first.queries, do_query.queries);
    assert!(
        first
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok)
    );

    // Let the first EDNS exchange time out, then hold its plain retry while
    // a separate DO=1 flight obtains the complete answer.
    let (size, plain_source) = peer.recv_from(&mut bytes).unwrap();
    let plain = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(plain.queries, first.queries);
    assert!(plain.edns.is_none());
    do_client
        .send_to(&do_query.to_vec().unwrap(), listener)
        .unwrap();
    let (size, complete_source) = peer.recv_from(&mut bytes).unwrap();
    let complete = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(complete.queries, first.queries);
    assert!(
        complete
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok)
    );
    answer(&peer, &complete, complete_source, A::new(192, 0, 2, 31));
    let complete_reply = receive(&do_client, listener);
    assert_eq!(complete_reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(complete_reply.answers.len(), 1);
    assert_eq!(
        complete_reply.answers[0].data,
        RData::A(A::new(192, 0, 2, 31))
    );

    answer(&peer, &plain, plain_source, A::new(192, 0, 2, 32));
    let plain_reply = receive(&plain_client, listener);
    assert_eq!(plain_reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(plain_reply.answers.len(), 1);
    assert_eq!(plain_reply.answers[0].data, RData::A(A::new(192, 0, 2, 32)));

    do_query.metadata.id = 54304;
    do_client
        .send_to(&do_query.to_vec().unwrap(), listener)
        .unwrap();
    let warm_do = receive(&do_client, listener);
    assert_eq!(warm_do.metadata.response_code, ResponseCode::NoError);
    assert_eq!(warm_do.answers.len(), 1);
    assert_eq!(warm_do.answers[0].data, complete_reply.answers[0].data);
    plain_client
        .send_to(&query(54305, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let warm_plain = receive(&plain_client, listener);
    assert_eq!(warm_plain.metadata.response_code, ResponseCode::NoError);
    assert_eq!(warm_plain.answers.len(), 1);
    assert_eq!(warm_plain.answers[0].data, complete_reply.answers[0].data);
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    no_peer_packet(&peer);
}

#[test]
fn s05_failure_001_edns_and_plain_timeout_are_bounded_and_cached() {
    const NAME: &str = "both-time-out.lab.example.com.";
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let (_daemon, listener) = start(
        peer.local_addr().unwrap(),
        json!({"workers":1,"queue":0,"waiters":2,"worker_ms":2500,"client_ms":2900}),
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .send_to(&query(54310, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let first_client = client.try_clone().unwrap();
    let first_reply = thread::spawn(move || receive(&first_client, listener));
    let mut peer_queries = Vec::new();
    let mut bytes = [0; 4096];
    while !first_reply.is_finished() {
        match peer.recv_from(&mut bytes) {
            Ok((size, _)) => {
                let request = Message::from_vec(&bytes[..size]).unwrap();
                assert_eq!(request.queries, query(54310, NAME).queries);
                peer_queries.push(request.edns.is_some());
            }
            Err(error) if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
            Err(error) => panic!("fallback outage peer read failed: {error}"),
        }
    }
    let first = first_reply.join().unwrap();
    assert_eq!(peer_queries, [true, false]);
    let expected_ede = vec![
        (22, format!("Request timed out for {NAME} A IN")),
        (13, format!("{NAME} A IN")),
    ];
    assert_upstream_failure(&first, 54310, NAME, &expected_ede);

    client
        .send_to(&query(54311, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let warm = receive(&client, listener);
    assert_upstream_failure(&warm, 54311, NAME, &expected_ede);
    no_peer_packet(&peer);
}

#[test]
fn s05_failure_001_validated_route_does_not_downgrade_to_plain_dns() {
    const NAME: &str = "checked-timeout.lab.example.com.";
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let (_daemon, listener) = start_with_validation(
        peer.local_addr().unwrap(),
        json!({"workers":1,"queue":0,"waiters":2,"worker_ms":2500,"client_ms":2900}),
        true,
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .send_to(&query(54320, NAME).to_vec().unwrap(), listener)
        .unwrap();
    let waiting_client = client.try_clone().unwrap();
    let reply = thread::spawn(move || receive(&waiting_client, listener));
    let mut peer_queries = Vec::new();
    let mut bytes = [0; 4096];
    while !reply.is_finished() {
        match peer.recv_from(&mut bytes) {
            Ok((size, _)) => {
                let request = Message::from_vec(&bytes[..size]).unwrap();
                assert_eq!(request.queries, query(54320, NAME).queries);
                peer_queries.push(
                    request
                        .edns
                        .as_ref()
                        .is_some_and(|edns| edns.flags().dnssec_ok),
                );
            }
            Err(error) if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
            Err(error) => panic!("validated timeout peer read failed: {error}"),
        }
    }
    let response = reply.join().unwrap();
    assert_eq!(response.metadata.id, 54320);
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(peer_queries, [true]);
    no_peer_packet(&peer);
}
