//! S03-TRANSPORT-COUNTERS-001: operator snapshots from two independent daemons.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn signal(daemon: &Daemon, name: &str) {
    assert!(
        Command::new("kill")
            .args([name, &daemon.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
}

fn query_wire(id: u16, name: &str) -> Vec<u8> {
    let mut wire = Vec::with_capacity(12 + name.len() + 6);
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        assert!(!label.is_empty() && label.len() <= 63);
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.extend_from_slice(&[0, 0, 1, 0, 1]);
    wire
}

fn send_tcp_query(stream: &mut TcpStream, id: u16, name: &str) {
    let wire = query_wire(id, name);
    stream
        .write_all(&(wire.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(&wire).unwrap();
    stream.flush().unwrap();
}

#[path = "support/udp_observation.rs"]
mod udp_observation;

fn receive_datagram(socket: &UdpSocket, buffer: &mut [u8]) -> (usize, SocketAddr) {
    let budget = socket.read_timeout().unwrap().unwrap();
    udp_observation::recv_for(socket, buffer, budget).unwrap()
}

fn no_datagram(socket: &UdpSocket, buffer: &mut [u8]) {
    let received = udp_observation::recv_for(socket, buffer, Duration::from_millis(100));
    assert!(
        matches!(&received, Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
        "unexpected UDP observation: {received:?}; bytes={:?}",
        received.as_ref().map(|(size, _)| &buffer[..*size])
    );
}

#[test]
fn s01_resource_001_opt_in_report_marks_absent_native_data_and_observes_shutdown() {
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_tdnsd"))
            .args(["--admin-listen", "127.0.0.1:0", "--resource-report"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = daemon.0.stdout.take().unwrap();
    let (ready, readiness) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.starts_with("admin listening on ") {
                let _ = ready.send(());
                break;
            }
        }
    });
    let stderr = daemon.0.stderr.take().unwrap();
    let (output, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if output.send(line).is_err() {
                break;
            }
        }
    });
    readiness.recv_timeout(Duration::from_secs(3)).unwrap();
    let read_report = |phase: &str| {
        loop {
            let line = lines.recv_timeout(Duration::from_secs(3)).unwrap();
            if line.starts_with("resource_budget version=3 ") {
                assert!(line.contains(&format!("phase={phase}")));
                assert!(line.contains("rss_budget=unconfigured"));
                assert!(line.contains("rss_bytes="));
                assert!(line.contains("encrypted_connections_per_client=16"));
                assert!(line.contains("encrypted_streams_per_client=16"));
                assert!(line.contains("encrypted_waiters_per_client=8"));
                break;
            }
        }
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(3)).unwrap(),
            "client_admission version=1 registered_clients=0"
        );
        for name in ["connection", "stream", "resolver_waiter"] {
            let line = lines.recv_timeout(Duration::from_secs(3)).unwrap();
            assert!(line.starts_with(&format!("resource={name} active=0 ")));
        }
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(3)).unwrap(),
            "native_resource_budget unavailable=true"
        );
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(3)).unwrap(),
            "native_socket_ownership unavailable=true"
        );
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(3)).unwrap(),
            "hickory_cache_ownership version=2 sampling=best_effort recursor_instances=0 response_cache_entries=0 response_cache_capacity=0 validated_response_cache_entries=0 validated_response_cache_capacity=0 validation_cache_entries=0 validation_cache_capacity=0 mtl_ladder_cache_entries=0 mtl_ladder_cache_bytes=0 mtl_ladder_cache_entry_capacity=0 mtl_ladder_cache_byte_capacity=0 name_server_cache_entries=0 name_server_cache_capacity=0 connection_cache_entries=0 connection_cache_capacity=0 ordinary_resolver_instances=0 ordinary_response_cache_entries=0 ordinary_response_cache_capacity=0 ordinary_validation_cache_entries=0 ordinary_validation_cache_capacity=0 ordinary_mtl_ladder_cache_entries=0 ordinary_mtl_ladder_cache_bytes=0 ordinary_mtl_ladder_cache_entry_capacity=0 ordinary_mtl_ladder_cache_byte_capacity=0"
        );
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(3)).unwrap(),
            "forwarder_resource_budget unavailable=true"
        );
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(3)).unwrap(),
            "resource_unmeasured version=4 process_rss_budget=unconfigured socket_buffer_budget=unconfigured file_descriptor_budget=unconfigured encrypted_pool_residency=unavailable dnscrypt_session_residency=unavailable non_quic_connection_retirement=unavailable"
        );
        assert!(
            lines
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .starts_with("process_descriptors version=1 sampling=best_effort ")
        );
    };
    signal(&daemon, "-USR1");
    read_report("running");
    signal(&daemon, "-TERM");
    read_report("shutdown");
    assert!(daemon.0.wait().unwrap().success());
}

#[test]
fn s01_resource_001_explicit_forwarder_reports_shared_work_cache_and_shutdown() {
    explicit_forwarder_resources(false);
}

#[test]
fn s01_resource_001_shutdown_exposes_unfinished_shared_worker() {
    explicit_forwarder_resources(true);
}

fn explicit_forwarder_resources(stop_with_held_work: bool) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_tdnsd"))
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
                "--dns-request-timeout-ms",
                "3000",
                "--upstream-udp",
                &peer.local_addr().unwrap().to_string(),
                "--resource-report",
                "--resolver-active",
                "1",
                "--resolver-waiters",
                "2",
                "--forwarder-cache-entries",
                "4",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = daemon.0.stdout.take().unwrap();
    let (ready, readiness) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if ready.send(line).is_err() {
                break;
            }
        }
    });
    let stderr = daemon.0.stderr.take().unwrap();
    let (output, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if output.send(line).is_err() {
                break;
            }
        }
    });
    let address: SocketAddr = loop {
        let line = readiness.recv_timeout(Duration::from_secs(3)).unwrap();
        if let Some(address) = line.strip_prefix("DNS listening on ") {
            break address.parse().unwrap();
        }
    };
    let read_report = |phase: &str| {
        let mut observed_phase = false;
        loop {
            let line = lines.recv_timeout(Duration::from_secs(3)).unwrap();
            if line.starts_with("resource_budget version=3 ") {
                assert!(line.contains(&format!("phase={phase}")));
                observed_phase = true;
            }
            if line.starts_with("forwarder_resource_budget version=3 ") {
                assert!(observed_phase);
                break line;
            }
        }
    };
    macro_rules! sample_until {
        ($label:literal, $predicate:expr) => {{
            let until = Instant::now() + Duration::from_secs(3);
            loop {
                signal(&daemon, "-USR1");
                let report = read_report("running");
                if ($predicate)(&report) {
                    break report;
                }
                assert!(Instant::now() < until, "{}: {report}", $label);
                std::thread::sleep(Duration::from_millis(5));
            }
        }};
    }
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    for client in [&first, &second] {
        client.connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let wire = b"\x41\x01\x01\0\0\x01\0\0\0\0\0\0\x04held\x08resource\x07example\0\0\x01\0\x01";
    first.send(wire).unwrap();
    let mut buffer = [0; 2048];
    let (length, source) = receive_datagram(&peer, &mut buffer);
    let query = hickory_proto::op::Message::from_vec(&buffer[..length]).unwrap();
    assert_eq!(query.queries.len(), 1);
    assert_eq!(query.queries[0].name().to_ascii(), "held.resource.example.");
    assert_eq!(
        query.queries[0].query_type(),
        hickory_proto::rr::RecordType::A
    );
    let mut joined = wire.to_vec();
    joined[1] = 2;
    second.send(&joined).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        signal(&daemon, "-USR1");
        let report = read_report("running");
        if report.contains("waiters_in_use=2") && report.contains("single_flights=1") {
            assert!(report.contains("quiescent=false"));
            assert!(report.contains("managed_connection_limit=256"));
            assert!(report.contains("managed_upstreams_registered=0"));
            assert!(report.contains("active_limit=1") && report.contains("active_in_use=1"));
            assert!(report.contains("queue_limit=50") && report.contains("queued_in_use=0"));
            assert!(report.contains("cache_entry_limit=4"));
            assert!(report.contains("failure_expiry_records=0"));
            break;
        }
        assert!(
            Instant::now() < until,
            "shared forwarder ownership was not observed: {report}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut reply =
        hickory_proto::op::Message::response(query.metadata.id, hickory_proto::op::OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.metadata.recursion_desired = true;
    reply.add_query(query.queries[0].clone());
    reply.add_answer(hickory_proto::rr::Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A([192, 0, 2, 77].into())),
    ));
    peer.send_to(&reply.to_vec().unwrap(), source).unwrap();
    let verify_reply = |wire: &[u8], id| {
        let received = hickory_proto::op::Message::from_vec(wire).unwrap();
        assert_eq!(received.metadata.id, id);
        assert_eq!(
            received.metadata.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert_eq!(received.queries.len(), 1);
        assert_eq!(
            received.queries[0].name().to_ascii(),
            "held.resource.example."
        );
        assert_eq!(received.answers.len(), 1);
        assert!(received.answers[0].to_string().contains("192.0.2.77"));
    };
    for (client, id) in [(&first, 0x4101), (&second, 0x4102)] {
        let (length, _) = receive_datagram(client, &mut buffer);
        verify_reply(&buffer[..length], id);
    }
    first.send(wire).unwrap();
    let (length, _) = receive_datagram(&first, &mut buffer);
    verify_reply(&buffer[..length], 0x4101);
    no_datagram(&peer, &mut buffer);
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        signal(&daemon, "-USR1");
        let report = read_report("running");
        if report.contains("quiescent=true") {
            assert!(report.contains("cache_entries=1"));
            assert!(
                report.contains("cache_reserved_bytes=")
                    && !report.contains("cache_reserved_bytes=0")
            );
            break;
        }
        assert!(
            Instant::now() < until,
            "forwarder work did not recover: {report}"
        );
    }

    let name = "disconnect.resource.example";
    let mut cancelled_first = TcpStream::connect(address).unwrap();
    let mut cancelled_second = TcpStream::connect(address).unwrap();
    cancelled_first
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    cancelled_second
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    send_tcp_query(&mut cancelled_first, 0x4301, name);
    let (length, source) = receive_datagram(&peer, &mut buffer);
    let held_query = hickory_proto::op::Message::from_vec(&buffer[..length]).unwrap();
    assert_eq!(held_query.queries[0].name().to_ascii(), format!("{name}."));
    send_tcp_query(&mut cancelled_second, 0x4302, name);
    let two_callers = sample_until!(
        "explicit callers did not share one flight",
        |report: &str| {
            report.contains("active_in_use=1")
                && report.contains("waiters_in_use=2")
                && report.contains("single_flights=1")
        }
    );
    drop((cancelled_first, cancelled_second));
    let after_disconnect = sample_until!(
        "explicit caller disconnect released the worker",
        |report: &str| {
            report.contains("active_in_use=1")
                && report.contains("waiters_in_use=0")
                && report.contains("single_flights=1")
        }
    );
    let rejoin_id = 0x4303;
    first.send(&query_wire(rejoin_id, name)).unwrap();
    let after_rejoin = sample_until!(
        "explicit rejoin did not attach to retained work",
        |report: &str| {
            report.contains("active_in_use=1")
                && report.contains("waiters_in_use=1")
                && report.contains("single_flights=1")
        }
    );
    let mut upstream_answer = hickory_proto::op::Message::response(
        held_query.metadata.id,
        hickory_proto::op::OpCode::Query,
    );
    upstream_answer.metadata.recursion_available = true;
    upstream_answer.metadata.recursion_desired = true;
    upstream_answer.add_query(held_query.queries[0].clone());
    upstream_answer.add_answer(hickory_proto::rr::Record::from_rdata(
        held_query.queries[0].name().clone(),
        60,
        hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A([192, 0, 2, 78].into())),
    ));
    peer.send_to(&upstream_answer.to_vec().unwrap(), source)
        .unwrap();
    let (length, _) = receive_datagram(&first, &mut buffer);
    let rejoin_reply = hickory_proto::op::Message::from_vec(&buffer[..length]).unwrap();
    assert_eq!(rejoin_reply.metadata.id, rejoin_id);
    assert_eq!(
        rejoin_reply.metadata.response_code,
        hickory_proto::op::ResponseCode::NoError
    );
    assert_eq!(rejoin_reply.answers.len(), 1);
    no_datagram(&peer, &mut buffer);
    let after_peer_release = sample_until!("explicit flight did not drain", |report: &str| {
        report.contains("quiescent=true") && report.contains("cache_entries=2")
    });
    first.send(&query_wire(0x4304, name)).unwrap();
    let (length, _) = receive_datagram(&first, &mut buffer);
    let warm_reply = hickory_proto::op::Message::from_vec(&buffer[..length]).unwrap();
    assert_eq!(warm_reply.metadata.id, 0x4304);
    assert_eq!(
        warm_reply.metadata.response_code,
        hickory_proto::op::ResponseCode::NoError
    );
    no_datagram(&peer, &mut buffer);
    assert!(two_callers.contains("waiters_in_use=2"));
    assert!(after_disconnect.contains("waiters_in_use=0"));
    assert!(after_rejoin.contains("waiters_in_use=1"));
    assert!(after_peer_release.contains("cache_entries=2"));

    if stop_with_held_work {
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        first
            .send(b"\x42\x01\x01\0\0\x01\0\0\0\0\0\0\x05other\x08resource\x07example\0\0\x01\0\x01")
            .unwrap();
        let (length, _) = receive_datagram(&peer, &mut buffer);
        let held = hickory_proto::op::Message::from_vec(&buffer[..length]).unwrap();
        assert_eq!(held.queries[0].name().to_ascii(), "other.resource.example.");
    }
    signal(&daemon, "-TERM");
    let report = read_report("shutdown");
    if stop_with_held_work {
        assert!(report.contains("quiescent=false"));
        assert!(report.contains("active_in_use=1") && report.contains("single_flights=1"));
    } else {
        assert!(report.contains("quiescent=true"));
    }
    assert!(daemon.0.wait().unwrap().success());
}

fn native_resource_daemon(peer: &UdpSocket) -> (Daemon, SocketAddr, impl Fn(&str) -> String) {
    let path = std::env::temp_dir().join(format!(
        "tdns-s01-native-resource-{}-{}.json",
        std::process::id(),
        peer.local_addr().unwrap().port()
    ));
    let config = serde_json::json!({
        "views": [{"clients":"127.0.0.1/32","default":{
            "mode":"udp","address":peer.local_addr().unwrap(),"validate":false
        }}],
        "limits":{"workers":1,"queue":0,"waiters":2,"entries":4,"cache_bytes":8192,
            "client_ms":2500,"worker_ms":4000}
    });
    std::fs::write(&path, config.to_string()).unwrap();
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_tdnsd"))
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
                "--dns-request-timeout-ms",
                "3000",
                "--resource-report",
                "--resolver-config",
            ])
            .arg(&path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = daemon.0.stdout.take().unwrap();
    let (ready, readiness) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if ready.send(line).is_err() {
                break;
            }
        }
    });
    let stderr = daemon.0.stderr.take().unwrap();
    let (output, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if output.send(line).is_err() {
                break;
            }
        }
    });
    let address: SocketAddr = loop {
        let line = readiness.recv_timeout(Duration::from_secs(3)).unwrap();
        if let Some(address) = line.strip_prefix("DNS listening on ") {
            break address.parse().unwrap();
        }
    };
    std::fs::remove_file(path).unwrap();
    let read_report = move |phase: &str| {
        loop {
            let line = lines.recv_timeout(Duration::from_secs(3)).unwrap();
            if line.starts_with("resource_budget version=3 ") {
                assert!(line.contains(&format!("phase={phase}")));
                break;
            }
        }
        assert!(
            lines
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .starts_with("client_admission version=1")
        );
        for name in ["connection", "stream", "resolver_waiter"] {
            assert!(
                lines
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap()
                    .starts_with(&format!("resource={name} "))
            );
        }
        let native = lines.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(native.starts_with("native_resource_budget version=7 sampling=best_effort "));
        assert!(native.contains("socket_scope=project_managed"));
        assert!(native.contains("managed_connection_limit=256"));
        assert!(native.contains("managed_upstreams_registered=0"));
        assert!(native.contains("other_upstream_connections=unavailable"));
        let hickory = lines.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(hickory.starts_with("hickory_cache_ownership version=2 sampling=best_effort "));
        assert!(
            hickory.contains(
                "recursor_instances=0 response_cache_entries=0 response_cache_capacity=0"
            )
        );
        let sockets = lines.recv_timeout(Duration::from_secs(3)).unwrap();
        let (udp, rest) = sockets
            .strip_prefix("native_socket_ownership version=1 sampling=best_effort scope=native_non_pool_udp_tcp udp_sockets=")
            .unwrap()
            .split_once(' ')
            .unwrap();
        let udp: usize = udp.parse().unwrap();
        assert!(
            udp <= 1,
            "one-worker UDP fixture owns too many sockets: {sockets}"
        );
        assert_eq!(
            rest,
            format!(
                "tcp_streams=0 tcp_connecting=0 quiescent={} other_transports=unavailable",
                udp == 0
            )
        );
        if phase == "shutdown" {
            assert_eq!(udp, 0, "shutdown retained a native UDP socket");
        }
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(3)).unwrap(),
            "forwarder_resource_budget unavailable=true"
        );
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(3)).unwrap(),
            "resource_unmeasured version=4 process_rss_budget=unconfigured socket_buffer_budget=unconfigured file_descriptor_budget=unconfigured encrypted_pool_residency=unavailable dnscrypt_session_residency=unavailable non_quic_connection_retirement=unavailable"
        );
        assert!(
            lines
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .starts_with("process_descriptors version=1 sampling=best_effort ")
        );
        native
    };
    (daemon, address, read_report)
}

#[test]
fn s01_resource_001_native_report_observes_shared_work_and_shutdown() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, address, read_report) = native_resource_daemon(&peer);
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    for client in [&first, &second] {
        client.connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let wire = b"\x51\x01\x01\0\0\x01\0\0\0\0\0\0\x04held\x08resource\x07example\0\0\x01\0\x01";
    first.send(wire).unwrap();
    let mut buffer = [0; 2048];
    let (length, source) = receive_datagram(&peer, &mut buffer);
    let query = hickory_proto::op::Message::from_vec(&buffer[..length]).unwrap();
    let mut joined = wire.to_vec();
    joined[1] = 2;
    second.send(&joined).unwrap();

    let until = Instant::now() + Duration::from_secs(3);
    loop {
        signal(&daemon, "-USR1");
        let report = read_report("running");
        if report.contains("worker_limit=1 workers_in_use=1")
            && report.contains("foreground_queue_allowance=0 foreground_flight_limit=1 worker_acquisition_waiters=0 flights=1")
            && report.contains("waiter_limit=2 waiters_in_use=2")
        {
            assert!(report.contains("quiescent=false"));
            break;
        }
        assert!(
            Instant::now() < until,
            "native shared work not observed: {report}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut reply =
        hickory_proto::op::Message::response(query.metadata.id, hickory_proto::op::OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.metadata.recursion_desired = true;
    reply.add_query(query.queries[0].clone());
    reply.add_answer(hickory_proto::rr::Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A([192, 0, 2, 78].into())),
    ));
    peer.send_to(&reply.to_vec().unwrap(), source).unwrap();
    for (client, id) in [(&first, 0x5101), (&second, 0x5102)] {
        let (length, _) = receive_datagram(client, &mut buffer);
        let response = hickory_proto::op::Message::from_vec(&buffer[..length]).unwrap();
        assert_eq!(response.metadata.id, id);
        assert_eq!(response.answers.len(), 1);
        assert!(response.answers[0].to_string().contains("192.0.2.78"));
    }

    signal(&daemon, "-USR1");
    let report = read_report("running");
    assert!(report.contains("quiescent=true"));
    assert!(report.contains("flights=0"));
    assert!(report.contains("cache_entries=1"));
    assert!(report.contains("cache_plain_signature_misses=0 cache_plain_ttl_misses=0 "));
    assert!(report.contains("cache_reserved_bytes=") && !report.contains("cache_reserved_bytes=0"));
    signal(&daemon, "-TERM");
    let report = read_report("shutdown");
    assert!(report.contains("quiescent=true"));
    assert!(daemon.0.wait().unwrap().success());
}

#[test]
fn s05_failure_001_native_report_counts_plain_retry_miss_once() {
    use hickory_proto::op::{Edns, Message, OpCode};
    use hickory_proto::rr::{RData, Record, rdata::A};

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, address, read_report) = native_resource_daemon(&peer);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buffer = [0; 2048];
    let mut question = Message::from_vec(&query_wire(1, "retry.resource.example")).unwrap();
    // Let the first EDNS exchange time out. The retry has no OPT. Only the
    // first DO=1 read should need another upstream exchange.
    for (id, do_bit, expect_peer, value, misses) in [
        (1, false, true, 29, 0),
        (2, true, true, 31, 1),
        (3, true, false, 31, 1),
    ] {
        question.metadata.id = id;
        let mut edns = Edns::new();
        edns.set_dnssec_ok(do_bit);
        question.set_edns(edns);
        client.send(&question.to_vec().unwrap()).unwrap();
        if !do_bit {
            let (size, _) = receive_datagram(&peer, &mut buffer);
            let silent = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(silent.queries, question.queries);
            assert!(silent.edns.unwrap().flags().dnssec_ok);
        }
        let data = RData::A(A::new(192, 0, 2, value));
        if expect_peer {
            let (size, source) = receive_datagram(&peer, &mut buffer);
            let request = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(request.queries, question.queries);
            assert_eq!(
                request.edns.map(|edns| edns.flags().dnssec_ok),
                do_bit.then_some(true)
            );
            let mut reply = Message::response(request.metadata.id, OpCode::Query);
            reply.metadata.recursion_available = true;
            reply.metadata.recursion_desired = true;
            reply.add_query(question.queries[0].clone());
            reply.add_answer(Record::from_rdata(
                question.queries[0].name().clone(),
                60,
                data.clone(),
            ));
            peer.send_to(&reply.to_vec().unwrap(), source).unwrap();
        }
        let (size, _) = receive_datagram(&client, &mut buffer);
        let reply = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(reply.metadata.id, id);
        assert_eq!(reply.queries, question.queries);
        assert_eq!(reply.edns.unwrap().flags().dnssec_ok, do_bit);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].data, data);
        signal(&daemon, "-USR1");
        let report = read_report("running");
        assert!(report.contains(&format!(
            "cache_plain_signature_misses={misses} cache_plain_ttl_misses=0 "
        )));
    }
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.recv_from(&mut buffer).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    signal(&daemon, "-TERM");
    let report = read_report("shutdown");
    assert!(report.contains("cache_plain_signature_misses=1 cache_plain_ttl_misses=0 "));
    assert!(daemon.0.wait().unwrap().success());
}

fn snapshot(daemon: &Daemon, lines: &Receiver<String>) -> BTreeMap<(String, String), u64> {
    signal(daemon, "-USR1");
    let next = || lines.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(next(), "transport_counters version=1");
    let mut counts = BTreeMap::new();
    for _ in 0..8 * tdns_transport::TransportEvent::ALL.len() {
        let line = next();
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 3);
        let transport = fields[0].strip_prefix("transport=").unwrap().to_owned();
        let event = fields[1].strip_prefix("event=").unwrap().to_owned();
        let count = fields[2].strip_prefix("count=").unwrap().parse().unwrap();
        assert!(counts.insert((transport, event), count).is_none());
    }
    counts
}

#[test]
fn s03_transport_counters_001_signal_snapshot_and_dns_rejection() {
    for _ in 0..2 {
        let mut daemon = Daemon(
            Command::new(env!("CARGO_BIN_EXE_tdnsd"))
                .args([
                    "--admin-listen",
                    "127.0.0.1:0",
                    "--dns-listen",
                    "127.0.0.1:0",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = daemon.0.stdout.take().unwrap();
        let (ready, readiness) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if ready.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let stderr = daemon.0.stderr.take().unwrap();
        let (output, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                if output.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let address: SocketAddr = loop {
            let line = readiness.recv_timeout(Duration::from_secs(3)).unwrap();
            if let Some(address) = line.strip_prefix("DNS listening on ") {
                break address.parse().unwrap();
            }
        };
        assert!(snapshot(&daemon, &lines).values().all(|count| *count == 0));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client.send(&[0]).unwrap();
        let malformed = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        client.send(&malformed).unwrap();
        let mut response = [0; 512];
        let (length, _) = receive_datagram(&client, &mut response);
        assert_eq!(length, 12);
        assert_eq!(&response[..2], &[0x12, 0x34]);
        assert_eq!(response[3] & 15, 1); // prescribed FORMERR
        let query = b"\x12\x35\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01";
        client.send(query).unwrap();
        let (length, _) = receive_datagram(&client, &mut response);
        assert!(length >= 12);
        assert_eq!(&response[..2], &[0x12, 0x35]);
        assert_eq!(response[3] & 15, 5); // no configured resolver: REFUSED
        let counts = snapshot(&daemon, &lines);
        let udp = |event: &str| counts[&("Udp".to_owned(), event.to_owned())];
        assert_eq!(udp("received"), 3);
        assert_eq!(udp("malformed"), 1);
        assert_eq!(udp("malformed_dns"), 1);
        assert_eq!(udp("dispatched"), 2);
        assert_eq!(udp("replied"), 2);
        assert_eq!(udp("send_failure"), 0);
        assert_eq!(snapshot(&daemon, &lines), counts); // snapshots never reset totals
        signal(&daemon, "-TERM");
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = daemon.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < end, "daemon exceeded shutdown budget");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn s05_observability_001_native_operator_counters_match_cold_and_warm_peer_work() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let path = std::env::temp_dir().join(format!("tdns-s05-counters-{}.json", std::process::id()));
    let config = serde_json::json!({"views":[{"clients":"127.0.0.1/32","default":{
        "mode":"udp","address":peer.local_addr().unwrap(),"validate":false}}]});
    std::fs::write(&path, config.to_string()).unwrap();
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_tdnsd"))
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
                "--resolver-config",
            ])
            .arg(&path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let (ready, readiness) = mpsc::channel();
    let stdout = daemon.0.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if ready.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let (output, lines) = mpsc::channel();
    let stderr = daemon.0.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            if output.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let address: SocketAddr = loop {
        let line = readiness.recv_timeout(Duration::from_secs(3)).unwrap();
        if let Some(address) = line.strip_prefix("DNS listening on ") {
            break address.parse().unwrap();
        }
    };
    std::fs::remove_file(path).unwrap();
    let resolver_snapshot = || {
        let _transport = snapshot(&daemon, &lines);
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(3)).unwrap(),
            "resolver_counters version=1 mode=native"
        );
        let mut counts = BTreeMap::new();
        for _ in tdns_resolver::ResolverEvent::ALL {
            let line = lines.recv_timeout(Duration::from_secs(3)).unwrap();
            let fields: Vec<_> = line.split_whitespace().collect();
            assert_eq!(fields.len(), 2);
            let event = fields[0].strip_prefix("event=").unwrap().to_owned();
            let count: u64 = fields[1].strip_prefix("count=").unwrap().parse().unwrap();
            assert!(counts.insert(event, count).is_none());
        }
        counts
    };
    assert!(resolver_snapshot().values().all(|count| *count == 0));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let wire = b"\x12\x35\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01";
    client.send(wire).unwrap();
    let mut buffer = [0; 2048];
    let (n, source) = receive_datagram(&peer, &mut buffer);
    let query = hickory_proto::op::Message::from_vec(&buffer[..n]).unwrap();
    let mut reply =
        hickory_proto::op::Message::response(query.metadata.id, hickory_proto::op::OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.metadata.recursion_desired = true;
    reply.add_query(query.queries[0].clone());
    reply.add_answer(hickory_proto::rr::Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A([192, 0, 2, 1].into())),
    ));
    peer.send_to(&reply.to_vec().unwrap(), source).unwrap();
    let (n, _) = receive_datagram(&client, &mut buffer);
    let cold = buffer[..n].to_vec();
    client.send(wire).unwrap();
    let (n, _) = receive_datagram(&client, &mut buffer);
    assert_eq!(buffer[..n], cold);
    let counts = resolver_snapshot();
    for (event, expected) in [
        ("requests", 2),
        ("cache_hits", 1),
        ("cache_misses", 1),
        ("foreground_started", 1),
        ("upstream_exchange_attempts", 1),
        ("stale_responses", 0),
    ] {
        assert_eq!(counts[event], expected, "{event}");
    }
    assert_eq!(resolver_snapshot(), counts);
    signal(&daemon, "-TERM");
    assert!(daemon.0.wait().unwrap().success());
}
