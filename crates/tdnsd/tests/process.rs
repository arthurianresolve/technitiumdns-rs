use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");
static SCRATCH_ID: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        loop {
            let id = SCRATCH_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("tdnsd-upstream-{}-{id}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("upstream scratch: {error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
}

#[test]
fn refuses_non_loopback_admin() {
    for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
        let output = Command::new(DAEMON)
            .args(["--admin-listen", addr])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("requires a loopback address"));
    }
}

#[test]
fn rejects_invalid_outbound_sources_before_readiness() {
    for (flag, source) in [
        ("--outbound-v4", "0.0.0.0"),
        ("--outbound-v4", "224.0.0.1"),
        ("--outbound-v4", "255.255.255.255"),
        ("--outbound-v6", "::"),
        ("--outbound-v6", "ff02::1"),
        ("--outbound-v6", "::ffff:192.0.2.1"),
        ("--outbound-v6", "fe80::1"),
        ("--outbound-v6", "[2001:db8::1]:53"),
    ] {
        let output = Command::new(DAEMON)
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
                "--upstream-udp",
                "192.0.2.200:53",
                flag,
                source,
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{flag} {source}");
        assert!(output.stdout.is_empty(), "{flag} {source} became ready");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("invalid configured DNS source address"),
            "{flag} {source}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let output = Command::new(DAEMON)
        .args(["--outbound-v4", "192.0.2.11"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires a resolver peer"));
}

#[test]
fn rejects_invalid_ecs_source_maxima_before_readiness() {
    for (flag, value) in [
        ("--ecs-max-v4", "33"),
        ("--ecs-max-v4", "-1"),
        ("--ecs-max-v4", "not-a-prefix"),
        ("--ecs-max-v6", "129"),
        ("--ecs-max-v6", "256"),
    ] {
        let output = Command::new(DAEMON).args([flag, value]).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{flag} {value}");
        assert!(output.stdout.is_empty(), "{flag} {value} became ready");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("ECS maximum"), "{flag} {value}: {error}");
    }
}

#[test]
fn rejects_invalid_resolver_limits_before_readiness() {
    for (flag, value) in [
        ("--resolver-active", "0"),
        ("--resolver-active", "65"),
        ("--resolver-active", "invalid"),
        ("--resolver-waiters", "0"),
        ("--resolver-waiters", "257"),
        ("--forwarder-cache-entries", "0"),
        ("--forwarder-cache-entries", "1048577"),
        ("--forwarder-cache-entries", "invalid"),
    ] {
        let output = Command::new(DAEMON).args([flag, value]).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{flag} {value}");
        assert!(output.stdout.is_empty(), "{flag} {value} became ready");
    }
    let output = Command::new(DAEMON)
        .args(["--resolver-active", "1"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("resolver limits require a resolver peer")
    );
}

#[test]
fn rejects_invalid_dns_ingress_limits_before_readiness() {
    for value in ["0", "99", "60001", "not-a-duration"] {
        let output = Command::new(DAEMON)
            .args(["--dns-request-timeout-ms", value])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{value}");
        assert!(output.stdout.is_empty(), "{value} became ready");
        assert!(String::from_utf8_lossy(&output.stderr).contains("DNS request timeout"));
    }
    let output = Command::new(DAEMON)
        .args(["--dns-request-timeout-ms", "1000"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("DNS ingress limits require a DNS listener")
    );
    for value in ["0", "129", "not-a-limit"] {
        let output = Command::new(DAEMON)
            .args(["--dns-slots-per-peer", value])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{value}");
        assert!(output.stdout.is_empty(), "{value} became ready");
    }
    let output = Command::new(DAEMON)
        .args(["--dns-slots-per-peer", "64"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("DNS ingress limits require a DNS listener")
    );
}

#[test]
fn loopback_readiness_size_limit_and_sigterm() {
    let child = Command::new(DAEMON)
        .args(["--admin-listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);
    let stdout = daemon.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let _ = sender.send(line);
    });
    let line = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    let addr: SocketAddr = line
        .trim_end()
        .strip_prefix("admin listening on ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());

    let mut valid = connect(addr);
    valid
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n")
        .unwrap();
    valid.write_all(b"\r\n").unwrap();
    let mut response = String::new();
    valid.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("\r\n\r\nok\n"));

    let mut oversized = connect(addr);
    oversized.write_all(&[b'a'; 2048]).unwrap();
    response.clear();
    oversized.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 431"));

    let mut unfinished = connect(addr);
    unfinished.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
    stop(&mut daemon);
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

#[test]
fn explicit_dns_listener_answers_on_both_udp_and_tcp() {
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);
    let stdout = daemon.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let line = BufReader::new(stdout).lines().nth(1).unwrap().unwrap();
        let _ = sender.send(line);
    });
    let line = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    let listener: SocketAddr = line
        .strip_prefix("DNS listening on ")
        .unwrap()
        .parse()
        .unwrap();
    let query = b"\x8b\x2a\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01";

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    udp.send_to(query, listener).unwrap();
    let mut response = [0; 512];
    let (len, peer) = udp.recv_from(&mut response).unwrap();
    assert_eq!(peer, listener);
    assert_eq!(len, query.len());
    assert_eq!(&response[..2], &query[..2]);
    assert_eq!(&response[2..4], &[0x81, 5]); // QR, RD, and REFUSED. Recursion is unavailable.
    assert_eq!(&response[4..len], &query[4..]);

    let mut tcp = connect(listener);
    let prefix = u16::try_from(query.len()).unwrap().to_be_bytes();
    tcp.write_all(&[prefix.as_slice(), query].concat()).unwrap();
    let mut tcp_response = vec![0; len + 2];
    tcp.read_exact(&mut tcp_response).unwrap();
    assert_eq!(&tcp_response[..2], &prefix);
    assert_eq!(&tcp_response[2..], &response[..len]);

    stop(&mut daemon);
}

#[cfg(target_os = "linux")]
#[test]
fn wildcard_dns_listener_replies_from_each_destination() {
    let child = Command::new(DAEMON)
        .args(["--admin-listen", "127.0.0.1:0", "--dns-listen", "0.0.0.0:0"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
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
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let query = b"\x8b\x2a\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01";
    for destination in ["127.0.0.2", "127.0.0.3"] {
        let destination = SocketAddr::new(destination.parse().unwrap(), listener.port());
        client.send_to(query, destination).unwrap();
        let mut response = [0; 512];
        let (length, source) = client.recv_from(&mut response).unwrap();
        assert_eq!(source, destination);
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(&response[2..4], &[0x81, 5]);
        assert_eq!(length, query.len());
    }
    stop(&mut daemon);
}

#[test]
fn explicit_udp_upstream_resolves_cold_udp_and_warm_tcp_on_loopback() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--dns-request-timeout-ms",
            "3000",
            "--upstream-udp",
            &peer.local_addr().unwrap().to_string(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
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

    let mut query = Message::new(32000, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("daemon-forward.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();

    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.queries, query.queries);
    assert_eq!(upstream.metadata.id, 32000);
    assert!(upstream.metadata.recursion_desired);
    assert!(upstream.edns.is_none());
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.77".parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let (size, response_source) = client.recv_from(&mut buffer).unwrap();
    assert_eq!(response_source, listener);
    let cold = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(cold.metadata.id, 32000);
    assert!(cold.metadata.recursion_available);
    assert_eq!(cold.answers[0].data, answer.answers[0].data);

    query.metadata.id = 32001;
    let mut tcp = connect(listener);
    let wire = query.to_vec().unwrap();
    tcp.write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
        .unwrap();
    tcp.write_all(&wire).unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let extra_peer_seen = match peer.recv_from(&mut buffer) {
        Ok((size, source)) => {
            let unexpected = Message::from_vec(&buffer[..size]).unwrap();
            answer.metadata.id = unexpected.metadata.id;
            peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
            true
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            false
        }
        Err(error) => panic!("peer observer failed: {error}"),
    };
    let mut frame = [0; 2];
    tcp.read_exact(&mut frame).unwrap();
    let mut response = vec![0; usize::from(u16::from_be_bytes(frame))];
    tcp.read_exact(&mut response).unwrap();
    let warm = Message::from_vec(&response).unwrap();
    assert_eq!(warm.metadata.id, 32001);
    assert!(warm.metadata.recursion_available);
    assert_eq!(warm.answers[0].data, answer.answers[0].data);
    assert!(!extra_peer_seen, "warm answer requested the upstream peer");

    let mut ecs_query = Message::new(32002, MessageType::Query, OpCode::Query);
    ecs_query.metadata.recursion_desired = true;
    ecs_query.add_query(Query::query(
        Name::from_ascii("daemon-ecs.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "198.51.100.0".parse().unwrap(),
            25,
            0,
        )));
    ecs_query.edns = Some(edns);
    client
        .send_to(&ecs_query.to_vec().unwrap(), listener)
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream_ecs = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream_ecs.metadata.id, 32002);
    let Some(EdnsOption::Subnet(subnet)) = upstream_ecs
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("missing capped upstream ECS")
    };
    assert_eq!(subnet.addr().to_string(), "198.51.100.0");
    assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
    let mut ecs_answer = Message::new(32002, MessageType::Response, OpCode::Query);
    ecs_answer.queries.clone_from(&upstream_ecs.queries);
    ecs_answer.add_answer(Record::from_rdata(
        upstream_ecs.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.88".parse().unwrap())),
    ));
    let mut reply_edns = upstream_ecs.edns.as_ref().unwrap().clone();
    reply_edns.options_mut().remove(EdnsCode::Subnet);
    reply_edns
        .options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            subnet.addr(),
            subnet.source_prefix(),
            32,
        )));
    ecs_answer.edns = Some(reply_edns);
    peer.send_to(&ecs_answer.to_vec().unwrap(), source).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let cold_ecs = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(cold_ecs.answers[0].data, ecs_answer.answers[0].data);
    let Some(EdnsOption::Subnet(cold_subnet)) = cold_ecs
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("missing client ECS on cold reply")
    };
    assert_eq!(
        (cold_subnet.source_prefix(), cold_subnet.scope_prefix()),
        (25, 32)
    );
    ecs_query.metadata.id = 32003;
    client
        .send_to(&ecs_query.to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let warm_ecs = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm_ecs.metadata.id, 32003);
    assert_eq!(warm_ecs.answers[0].data, ecs_answer.answers[0].data);
    let Some(EdnsOption::Subnet(warm_subnet)) = warm_ecs
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("missing client ECS on warm reply")
    };
    assert_eq!(
        (warm_subnet.source_prefix(), warm_subnet.scope_prefix()),
        (25, 32)
    );
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    match peer.recv_from(&mut buffer) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        Ok(_) => panic!("warm ECS answer requested the upstream peer"),
        Err(error) => panic!("peer observer failed: {error}"),
    }
    stop(&mut daemon);
}

#[test]
fn s05_stale_001_daemon_opt_in_serves_stale_then_publishes_late_refresh() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--upstream-udp",
            &peer.local_addr().unwrap().to_string(),
            "--serve-stale-seconds",
            "20",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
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
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut query = Message::new(58001, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("stale-daemon.example.").unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let mut buffer = [0; 4096];
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    let mut prime = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    prime.queries.clone_from(&upstream.queries);
    prime.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        1,
        RData::A(A("192.0.2.1".parse().unwrap())),
    ));
    peer.send_to(&prime.to_vec().unwrap(), source).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    assert_eq!(
        Message::from_vec(&buffer[..size]).unwrap().answers[0].data,
        prime.answers[0].data
    );
    thread::sleep(Duration::from_millis(1100));

    query.metadata.id = 58002;
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let refresh = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(refresh.metadata.id, 58002);
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let stale = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(stale.metadata.id, 58002);
    assert_eq!(stale.answers[0].data, prime.answers[0].data);
    assert_eq!(stale.answers[0].ttl, 30);
    let Some(EdnsOption::Unknown(15, ede)) = stale
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
    else {
        panic!("stale daemon reply lost EDE");
    };
    assert_eq!(u16::from_be_bytes([ede[0], ede[1]]), 3);
    assert_eq!(&ede[2..], b"stale-daemon.example A IN");
    let mut replacement = Message::new(
        refresh.metadata.id,
        MessageType::Response,
        refresh.metadata.op_code,
    );
    replacement.queries.clone_from(&refresh.queries);
    replacement.add_answer(Record::from_rdata(
        refresh.queries[0].name.clone(),
        20,
        RData::A(A("192.0.2.2".parse().unwrap())),
    ));
    peer.send_to(&replacement.to_vec().unwrap(), source)
        .unwrap();
    thread::sleep(Duration::from_millis(50));
    query.metadata.id = 58003;
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let next = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(next.answers[0].data, replacement.answers[0].data);
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    stop(&mut daemon);
}

#[test]
fn serve_stale_requires_a_resolver_and_bounded_window_before_readiness() {
    let without_peer = Command::new(DAEMON)
        .args(["--dns-listen", "127.0.0.1:0", "--serve-stale-seconds", "20"])
        .output()
        .unwrap();
    assert_eq!(without_peer.status.code(), Some(2));
    assert!(without_peer.stdout.is_empty());
    for window in ["0", "9", "604801", "not-a-number"] {
        let output = Command::new(DAEMON)
            .args([
                "--dns-listen",
                "127.0.0.1:0",
                "--upstream-udp",
                "127.0.0.1:53",
                "--serve-stale-seconds",
                window,
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{window}");
        assert!(output.stdout.is_empty(), "{window} announced readiness");
    }
}

#[test]
fn s05_sharing_001_daemon_udp_timeout_then_tcp_client_gets_shared_answer() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--dns-request-timeout-ms",
            "3000",
            "--upstream-udp",
            &peer.local_addr().unwrap().to_string(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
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

    let mut query = Message::new(42000, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("held-sharing.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    first
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.metadata.id, 42000);

    thread::sleep(Duration::from_secs(1));
    query.metadata.id = 42001;
    let mut second = connect(listener);
    second
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let wire = query.to_vec().unwrap();
    second
        .write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
        .unwrap();
    second.write_all(&wire).unwrap();

    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let timed_out = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(timed_out.metadata.id, 42000);
    assert_eq!(timed_out.metadata.response_code, ResponseCode::ServFail);
    assert!(timed_out.answers.is_empty());
    let Some(EdnsOption::Unknown(15, ede)) = timed_out
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
    else {
        panic!("client wait timeout lost EDE");
    };
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-sharing-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0]["first"]["ede"][0];
    assert_eq!(
        u64::from(u16::from_be_bytes([ede[0], ede[1]])),
        expected["code"]
    );
    assert_eq!(std::str::from_utf8(&ede[2..]).unwrap(), expected["text"]);
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));

    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.82".parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let mut prefix = [0; 2];
    second.read_exact(&mut prefix).unwrap();
    let mut frame = vec![0; usize::from(u16::from_be_bytes(prefix))];
    second.read_exact(&mut frame).unwrap();
    let survived = Message::from_vec(&frame).unwrap();
    assert_eq!(survived.metadata.id, 42001);
    assert_eq!(survived.answers[0].data, answer.answers[0].data);
    assert!(
        survived
            .edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
            .is_none()
    );

    query.metadata.id = 42002;
    first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.id, 42002);
    assert_eq!(warm.answers[0].data, answer.answers[0].data);
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    stop(&mut daemon);
}

#[test]
fn s05_sharing_002_daemon_tcp_disconnect_keeps_worker_for_later_udp_cache_hit() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--upstream-udp",
            &peer.local_addr().unwrap().to_string(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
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

    let mut query = Message::new(43000, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("disconnected-sharing.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    let mut client = connect(listener);
    let wire = query.to_vec().unwrap();
    client
        .write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
        .unwrap();
    client.write_all(&wire).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.metadata.id, 43000);
    drop(client);

    thread::sleep(Duration::from_millis(1200));
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.83".parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    thread::sleep(Duration::from_millis(100));

    let later = UdpSocket::bind("127.0.0.1:0").unwrap();
    later
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    query.metadata.id = 43001;
    later.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = later.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.id, 43001);
    assert_eq!(warm.answers[0].data, answer.answers[0].data);
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    stop(&mut daemon);
}

#[test]
fn truncated_upstream_udp_reply_uses_tcp_before_answering_client() {
    // UDP's ephemeral port can already be occupied by an unrelated TCP socket.
    let (peer_udp, peer_tcp, peer_addr) = (0..32)
        .find_map(|_| {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = udp.local_addr().unwrap();
            match TcpListener::bind(addr) {
                Ok(tcp) => Some((udp, tcp, addr)),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => None,
                Err(error) => panic!("TCP peer bind failed: {error}"),
            }
        })
        .expect("no shared UDP/TCP loopback port available after 32 attempts");
    peer_udp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_tcp.set_nonblocking(true).unwrap();
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--upstream-udp",
            &peer_addr.to_string(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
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
    let mut query = Message::new(32100, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("fallback.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer_udp.recv_from(&mut buffer).unwrap();
    let upstream_wire = buffer[..size].to_vec();
    let upstream = Message::from_vec(&upstream_wire).unwrap();
    let mut truncated = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    truncated.queries.clone_from(&upstream.queries);
    truncated.metadata.truncation = true;
    peer_udp
        .send_to(&truncated.to_vec().unwrap(), source)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut stream = loop {
        match peer_tcp.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "upstream TCP fallback did not connect"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("TCP peer accept failed: {error}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).unwrap();
    let mut tcp_query = vec![0; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut tcp_query).unwrap();
    assert_eq!(tcp_query, upstream_wire);
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.90".parse().unwrap())),
    ));
    let answer_wire = answer.to_vec().unwrap();
    stream
        .write_all(&u16::try_from(answer_wire.len()).unwrap().to_be_bytes())
        .unwrap();
    stream.write_all(&answer_wire).unwrap();
    let (size, from) = client.recv_from(&mut buffer).unwrap();
    assert_eq!(from, listener);
    let cold = Message::from_vec(&buffer[..size]).unwrap();
    assert!(!cold.metadata.truncation);
    assert!(cold.metadata.recursion_available);
    assert_eq!(cold.answers[0].data, answer.answers[0].data);

    query.metadata.id = 32101;
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.id, 32101);
    assert_eq!(warm.answers[0].data, answer.answers[0].data);
    peer_udp
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    match peer_udp.recv_from(&mut buffer) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        Ok(_) => panic!("warm fallback answer made a new UDP query"),
        Err(error) => panic!("UDP peer observer failed: {error}"),
    }
    assert!(
        matches!(peer_tcp.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    stop(&mut daemon);
}

#[test]
fn udp_upstream_rejects_invalid_peer_before_readiness() {
    for peer in [
        "0.0.0.0:53",
        "127.0.0.1:0",
        "224.0.0.1:53",
        "255.255.255.255:53",
    ] {
        let output = Command::new(DAEMON)
            .args(["--dns-listen", "127.0.0.1:0", "--upstream-udp", peer])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("concrete unicast"));
    }
    let no_dns = Command::new(DAEMON)
        .args(["--upstream-udp", "127.0.0.1:53011"])
        .output()
        .unwrap();
    assert_eq!(no_dns.status.code(), Some(2));
    assert!(no_dns.stdout.is_empty());
    assert!(String::from_utf8_lossy(&no_dns.stderr).contains("requires a DNS listener"));
}

#[test]
fn configured_client_acl_does_not_gain_loopback_access_from_udp_upstream() {
    let scratch = Scratch::new();
    let config = scratch.0.join("policy.json");
    std::fs::write(
        &config,
        r#"{"cache_directory":"feed-cache","clients":["127.0.0.2/32"],"feeds":[{"id":"control","url":"http://127.0.0.1:1/hosts","mode":"block"}]}"#,
    )
    .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--upstream-udp",
            &peer.local_addr().unwrap().to_string(),
            "--blocking-config",
        ])
        .arg(&config)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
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
    let query = b"\x8b\x2a\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01";
    let allowed = UdpSocket::bind("127.0.0.2:0").unwrap();
    allowed
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    allowed.send_to(query, listener).unwrap();
    let mut buffer = [0; 512];
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.metadata.id, 0x8b2a);
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.77".parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let (size, _) = allowed.recv_from(&mut buffer).unwrap();
    let allowed_response = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(allowed_response.answers[0].data, answer.answers[0].data);

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(query, listener).unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    match peer.recv_from(&mut buffer) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        Ok(_) => panic!("denied client reached the upstream peer"),
        Err(error) => panic!("peer observer failed: {error}"),
    }
    let (size, from) = client.recv_from(&mut buffer).unwrap();
    assert_eq!(from, listener);
    assert_eq!(&buffer[..2], &query[..2]);
    assert_eq!(&buffer[2..4], &[0x81, 5]);
    assert_eq!(size, query.len());
    stop(&mut daemon);
}

#[test]
fn encrypted_listeners_require_an_identity_and_concrete_address() {
    for flag in [
        "--dot-listen",
        "--doh2-listen",
        "--doh3-listen",
        "--doq-listen",
    ] {
        let missing = Command::new(DAEMON)
            .args([flag, "127.0.0.1:0"])
            .output()
            .unwrap();
        assert_eq!(missing.status.code(), Some(2));
        assert!(missing.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&missing.stderr)
                .contains("require both --tls-cert and --tls-key")
        );

        let wildcard = Command::new(DAEMON)
            .args([flag, "0.0.0.0:0"])
            .output()
            .unwrap();
        assert_eq!(wildcard.status.code(), Some(2));
        assert!(wildcard.stdout.is_empty());
        assert!(String::from_utf8_lossy(&wildcard.stderr).contains("requires a concrete"));
    }
}

#[test]
fn encrypted_configuration_failure_does_not_publish_readiness() {
    // The test executable is an existing regular file that cannot parse as PEM.
    let binary = std::env::current_exe().unwrap();
    let output = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dot-listen",
            "127.0.0.1:0",
            "--tls-cert",
        ])
        .arg(&binary)
        .arg("--tls-key")
        .arg(&binary)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("TLS certificate"));
}

#[test]
fn explicit_proxy_listeners_dispatch_wire_dns_on_both_transports() {
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--proxy-udp-listen",
            "127.0.0.1:0",
            "--proxy-tcp-listen",
            "127.0.0.1:0",
            "--proxy-trust",
            "127.0.0.1",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);
    let stdout = daemon.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().skip(1).take(2) {
            sender.send(line.unwrap()).unwrap();
        }
    });
    let addresses: Vec<SocketAddr> = ["PROXY UDP listening on ", "PROXY TCP listening on "]
        .into_iter()
        .map(|prefix| {
            receiver
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .strip_prefix(prefix)
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    let query = b"\x97\x22\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01";

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let local_v2 = b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0";
    udp.send_to(&[local_v2.as_slice(), query].concat(), addresses[0])
        .unwrap();
    let mut answer = [0; 512];
    let (size, from) = udp.recv_from(&mut answer).unwrap();
    assert_eq!(from, addresses[0]);
    assert_eq!(size, query.len());
    assert_eq!(&answer[..2], &query[..2]);
    assert_eq!(&answer[2..4], &[0x81, 5]);
    assert_eq!(&answer[4..size], &query[4..]);

    let mut tcp = connect(addresses[1]);
    let forwarded_v1 = b"PROXY TCP4 192.0.2.20 192.0.2.40 1234 53\r\n";
    let length = u16::try_from(query.len()).unwrap().to_be_bytes();
    tcp.write_all(&[forwarded_v1.as_slice(), length.as_slice(), query].concat())
        .unwrap();
    let mut reply = vec![0; size + 2];
    tcp.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..2], &length);
    assert_eq!(&reply[2..], &answer[..size]);
    stop(&mut daemon);
}

#[test]
fn proxy_configuration_requires_both_a_listener_and_trusted_peer() {
    for flags in [
        ["--proxy-udp-listen", "127.0.0.1:0"],
        ["--proxy-tcp-listen", "127.0.0.1:0"],
        ["--proxy-trust", "127.0.0.1"],
    ] {
        let output = Command::new(DAEMON).args(flags).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("must be configured together"));
    }
}
