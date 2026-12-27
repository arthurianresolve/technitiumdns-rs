//! Q046 pairs original resource ownership observations with the daemon's
//! current native resolver report and exercises the matching caller lifecycles.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");
const REPORT_TIMEOUT: Duration = Duration::from_secs(3);

struct RunningDaemon {
    child: Child,
    address: SocketAddr,
    reports: Receiver<String>,
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl RunningDaemon {
    fn start(peer: SocketAddr, client_timeout_ms: u64) -> Self {
        let config_path = std::env::temp_dir().join(format!(
            "tdns-q046-{}-{}.json",
            std::process::id(),
            peer.port()
        ));
        let config = json!({
            "views": [{"clients":"127.0.0.1/32","default":{
                "mode":"udp","address":peer.to_string(),"validate":false
            }}],
            "limits":{
                "workers":1,"queue":50,"waiters":16,"entries":4,"cache_bytes":8192,
                "client_ms":client_timeout_ms,"worker_ms":6000
            }
        });
        std::fs::write(&config_path, config.to_string()).unwrap();
        let mut child = Command::new(DAEMON)
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
                "--resource-report",
                "--dns-request-timeout-ms",
                "3000",
                "--resolver-config",
            ])
            .arg(&config_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if ready_tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr = child.stderr.take().unwrap();
        let (report_tx, report_rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if report_tx.send(line).is_err() {
                    break;
                }
            }
        });
        let address = loop {
            let line = ready_rx
                .recv_timeout(REPORT_TIMEOUT)
                .unwrap_or_else(|error| {
                    panic!(
                        "daemon did not announce readiness: {error}; stderr={:?}",
                        report_rx.try_iter().collect::<Vec<_>>()
                    )
                });
            if let Some(address) = line.strip_prefix("DNS listening on ") {
                break address.parse().unwrap();
            }
        };
        std::fs::remove_file(config_path).unwrap();
        Self {
            child,
            address,
            reports: report_rx,
        }
    }

    fn signal(&self, signal: &str) {
        assert!(
            Command::new("kill")
                .args([signal, &self.child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    fn sample(&self) -> Value {
        let mut lines = Vec::new();
        loop {
            let line = self.reports.recv_timeout(REPORT_TIMEOUT).unwrap();
            let done = line.starts_with("resource_unmeasured version=");
            if line.starts_with("resource_budget version=")
                || line.starts_with("client_admission ")
                || line.starts_with("resource=")
                || line.starts_with("native_resource_budget ")
                || line.starts_with("forwarder_resource_budget ")
                || done
            {
                lines.push(line);
            }
            if done {
                break;
            }
        }
        let native = lines
            .iter()
            .find(|line| line.starts_with("native_resource_budget version="))
            .expect("native resource report is present");
        assert!(native.contains("worker_limit=1"), "{native}");
        assert!(native.contains("foreground_queue_allowance=50"), "{native}");
        assert!(native.contains("foreground_flight_limit=51"), "{native}");
        json!({"lines": lines, "native": native})
    }

    fn running_sample(&self) -> Value {
        self.signal("-USR1");
        self.sample()
    }

    fn until_native(&self, label: &str, predicate: impl Fn(&str) -> bool) -> Value {
        let deadline = Instant::now() + REPORT_TIMEOUT;
        loop {
            let snapshot = self.running_sample();
            let native = snapshot["native"].as_str().unwrap();
            if predicate(native) {
                return snapshot;
            }
            assert!(Instant::now() < deadline, "{label}: last sample {native}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn shutdown_sample(&mut self) -> Value {
        self.signal("-TERM");
        let snapshot = self.sample();
        assert!(
            snapshot["lines"][0]
                .as_str()
                .unwrap()
                .contains("phase=shutdown")
        );
        assert!(self.child.wait().unwrap().success());
        snapshot
    }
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

fn send_tcp(stream: &mut TcpStream, message: &Message) {
    let wire = message.to_vec().unwrap();
    stream
        .write_all(&(wire.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(&wire).unwrap();
    stream.flush().unwrap();
}

fn read_tcp(stream: &mut TcpStream) -> Message {
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).unwrap();
    let mut frame = vec![0; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut frame).unwrap();
    Message::from_vec(&frame).unwrap()
}

fn receive_query(peer: &UdpSocket, name: &str) -> (Message, SocketAddr) {
    let mut buffer = [0; 4096];
    let (length, source) = peer.recv_from(&mut buffer).unwrap();
    let query = Message::from_vec(&buffer[..length]).unwrap();
    assert_eq!(query.queries.len(), 1);
    assert_eq!(query.queries[0].name().to_ascii(), format!("{name}."));
    assert_eq!(query.queries[0].query_type(), RecordType::A);
    (query, source)
}

fn answer(query: &Message) -> Message {
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = true;
    response.add_query(query.queries[0].clone());
    response.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        RData::A(A([192, 0, 2, 46].into())),
    ));
    response
}

fn receive_udp(client: &UdpSocket, id: u16, rcode: ResponseCode) -> Message {
    let mut buffer = [0; 2048];
    let (length, _) = client.recv_from(&mut buffer).unwrap();
    let response = Message::from_vec(&buffer[..length]).unwrap();
    assert_eq!(response.metadata.id, id);
    assert_eq!(
        response.metadata.response_code, rcode,
        "response={response:?}"
    );
    response
}

fn ede_codes(message: &Message) -> Vec<u16> {
    message
        .edns
        .as_ref()
        .into_iter()
        .flat_map(|edns| edns.options().get_all(EdnsCode::Unknown(15)))
        .filter_map(|option| match option {
            EdnsOption::Unknown(15, data) if data.len() >= 2 => {
                Some(u16::from_be_bytes([data[0], data[1]]))
            }
            _ => None,
        })
        .collect()
}

fn assert_no_peer_query(peer: &UdpSocket) -> usize {
    peer.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut buffer = [0; 4096];
    match peer.recv_from(&mut buffer) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            0
        }
        Ok(_) => 1,
        Err(error) => panic!("unexpected peer read error: {error}"),
    }
}

fn digest_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

#[test]
fn q046_candidate_resource_fields_and_native_lifecycles_match_the_paired_schedule() {
    let mut capture = json!({
        "schema": "q046-candidate-resource-capture-v1",
        "case_id": "S01-RESOURCE-001",
        "capture_process_id": std::process::id(),
        "source_commit": std::env::var("TDNS_Q046_SOURCE_COMMIT").unwrap_or_else(|_| "uncommitted".into()),
        "daemon_sha256": digest_hex(&Sha256::digest(std::fs::read(DAEMON).unwrap())),
    });

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    let mut daemon = RunningDaemon::start(peer.local_addr().unwrap(), 2500);
    let name = "cancel.resource.fixture.example.com";
    let mut first = TcpStream::connect(daemon.address).unwrap();
    let mut second = TcpStream::connect(daemon.address).unwrap();
    first.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    second.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    send_tcp(&mut first, &query(0x4601, name));
    let (peer_query, peer_source) = receive_query(&peer, name);
    send_tcp(&mut second, &query(0x4602, name));
    let two_callers = daemon.until_native("two callers did not share one flight", |line| {
        line.contains("workers_in_use=1")
            && line.contains("flights=1")
            && line.contains("waiters_in_use=2")
    });
    drop(first);
    drop(second);
    let after_disconnect =
        daemon.until_native("caller cancellation released shared work", |line| {
            line.contains("workers_in_use=1")
                && line.contains("flights=1")
                && line.contains("waiters_in_use=0")
        });
    let rejoin = UdpSocket::bind("127.0.0.1:0").unwrap();
    rejoin.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    rejoin
        .send_to(&query(0x4603, name).to_vec().unwrap(), daemon.address)
        .unwrap();
    let after_rejoin = daemon.until_native("rejoining caller missed retained flight", |line| {
        line.contains("workers_in_use=1")
            && line.contains("flights=1")
            && line.contains("waiters_in_use=1")
    });
    peer.send_to(&answer(&peer_query).to_vec().unwrap(), peer_source)
        .unwrap();
    let cancelled_answer = receive_udp(&rejoin, 0x4603, ResponseCode::NoError);
    assert_eq!(cancelled_answer.answers.len(), 1);
    assert_eq!(
        cancelled_answer.answers[0].data,
        RData::A(A([192, 0, 2, 46].into()))
    );
    let repeated_peer_queries = assert_no_peer_query(&peer);
    let cancelled_released = daemon.until_native("cancelled-caller flight did not drain", |line| {
        line.contains("workers_in_use=0") && line.contains("flights=0")
    });
    let cancelled_shutdown = daemon.shutdown_sample();
    capture["cancel_and_rejoin"] = json!({
        "configured_resolver_client_timeout_ms": 2500,
        "peer_queries": 1,
        "post_release_peer_queries": repeated_peer_queries,
        "survivor_rcode": "NOERROR",
        "samples": {
            "two_callers": two_callers,
            "after_both_disconnect": after_disconnect,
            "after_rejoin": after_rejoin,
            "after_peer_release": cancelled_released,
            "after_shutdown": cancelled_shutdown
        }
    });

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    let mut daemon = RunningDaemon::start(peer.local_addr().unwrap(), 1200);
    let name = "deadline.resource.fixture.example.com";
    let mut expiring = TcpStream::connect(daemon.address).unwrap();
    expiring.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    send_tcp(&mut expiring, &query(0x4621, name));
    let (peer_query, peer_source) = receive_query(&peer, name);
    thread::sleep(Duration::from_millis(600));
    let survivor = UdpSocket::bind("127.0.0.1:0").unwrap();
    survivor.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    survivor
        .send_to(&query(0x4622, name).to_vec().unwrap(), daemon.address)
        .unwrap();
    let two_deadline_callers =
        daemon.until_native("survivor did not join the held flight", |line| {
            line.contains("workers_in_use=1")
                && line.contains("flights=1")
                && line.contains("waiters_in_use=2")
        });
    let timeout_response = read_tcp(&mut expiring);
    assert_eq!(timeout_response.metadata.id, 0x4621);
    assert_eq!(
        timeout_response.metadata.response_code,
        ResponseCode::ServFail
    );
    let timeout_ede_codes = ede_codes(&timeout_response);
    assert_eq!(timeout_ede_codes, [0]);
    let survivor_waiting = daemon.until_native("expired caller ended survivor flight", |line| {
        line.contains("workers_in_use=1")
            && line.contains("flights=1")
            && line.contains("waiters_in_use=1")
    });
    let rejoin = UdpSocket::bind("127.0.0.1:0").unwrap();
    rejoin.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    rejoin
        .send_to(&query(0x4623, name).to_vec().unwrap(), daemon.address)
        .unwrap();
    let after_deadline_rejoin =
        daemon.until_native("rejoin did not attach to survivor flight", |line| {
            line.contains("workers_in_use=1")
                && line.contains("flights=1")
                && line.contains("waiters_in_use=2")
        });
    peer.send_to(&answer(&peer_query).to_vec().unwrap(), peer_source)
        .unwrap();
    let survivor_reply = receive_udp(&survivor, 0x4622, ResponseCode::NoError);
    let rejoin_reply = receive_udp(&rejoin, 0x4623, ResponseCode::NoError);
    assert_eq!(survivor_reply.answers.len(), 1);
    assert_eq!(rejoin_reply.answers.len(), 1);
    let deadline_post_release_peer_queries = assert_no_peer_query(&peer);
    let deadline_released = daemon.until_native("deadline flight did not drain", |line| {
        line.contains("workers_in_use=0")
            && line.contains("flights=0")
            && line.contains("cache_entries=1")
    });
    rejoin
        .send_to(&query(0x4624, name).to_vec().unwrap(), daemon.address)
        .unwrap();
    let warm_reply = receive_udp(&rejoin, 0x4624, ResponseCode::NoError);
    assert_eq!(warm_reply.answers.len(), 1);
    let warm_post_release_peer_queries = assert_no_peer_query(&peer);
    let deadline_shutdown = daemon.shutdown_sample();
    capture["deadline_rejoin"] = json!({
        "client_timeout_ms": 1200,
        "survivor_start_delay_ms": 600,
        "first_rcode": "SERVFAIL",
        "first_ede_codes": timeout_ede_codes,
        "survivor_rcode": "NOERROR",
        "rejoin_rcode": "NOERROR",
        "peer_queries": 1,
        "post_release_peer_queries": deadline_post_release_peer_queries,
        "warm_lookup_post_release_peer_queries": warm_post_release_peer_queries,
        "samples": {
            "two_deadline_callers": two_deadline_callers,
            "survivor_waiting_after_deadline": survivor_waiting,
            "after_rejoin": after_deadline_rejoin,
            "after_peer_release": deadline_released,
            "after_shutdown": deadline_shutdown
        }
    });

    if let Some(path) = std::env::var_os("TDNS_Q046_CAPTURE_PATH") {
        let path = std::path::PathBuf::from(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, serde_json::to_vec_pretty(&capture).unwrap()).unwrap();
    }
}
