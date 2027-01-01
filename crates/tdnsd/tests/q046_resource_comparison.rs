//! Q046 compares configured native and explicit-peer lifecycles with the
//! pinned original. The optional isolated iterative schedule reports its
//! root-query counts separately while using the original 10-second client
//! deadline for its held-flight rejoin.

#[path = "support/q046_peer.rs"]
mod q046_peer;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use q046_peer::{Peer, QUIET};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");
const REPORT_TIMEOUT: Duration = Duration::from_secs(3);
const CLIENT_MS: u64 = 1200;
const ITERATIVE_CLIENT_MS: u64 = 10_000;
const ITERATIVE_WORKER_MS: u64 = 12_000;
const JOIN: Duration = Duration::from_millis(100);
const DISCONNECTED: Duration = Duration::from_millis(1750);
const ITERATIVE_RELEASE_AFTER: Duration = Duration::from_millis(3200);

#[derive(Clone, Copy)]
enum Route {
    Native,
    Iterative,
    Explicit,
}

impl Route {
    fn report(self) -> &'static str {
        match self {
            Self::Native | Self::Iterative => "native_resource_budget version=7 ",
            Self::Explicit => "forwarder_resource_budget version=3 ",
        }
    }

    /// The two reports expose different work owners. Compare an individual
    /// flight with its worker, independently of connection reservations.
    fn ownership(self, line: &str, waiters: usize, active: usize) -> bool {
        let (worker, flight) = match self {
            Self::Native | Self::Iterative => ("workers_in_use", "flights"),
            Self::Explicit => ("active_in_use", "single_flights"),
        };
        has(line, "waiters_in_use", waiters)
            && has(line, worker, active)
            && has(line, flight, active)
    }
}

fn has(line: &str, field: &str, value: usize) -> bool {
    let pair = format!("{field}={value}");
    line.split_ascii_whitespace().any(|token| token == pair)
}

fn field_usize(line: &str, field: &str) -> usize {
    let prefix = format!("{field}=");
    line.split_ascii_whitespace()
        .find_map(|token| token.strip_prefix(&prefix))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("missing numeric {field} in {line}"))
}

fn hickory_report(lines: &[String]) -> &str {
    lines
        .iter()
        .find(|line| line.starts_with("hickory_cache_ownership version=2 "))
        .map(String::as_str)
        .expect("Hickory cache ownership report")
}

fn explicit_peer_socket_report(lines: &[String]) -> &str {
    lines
        .iter()
        .find(|line| line.starts_with("explicit_peer_socket_ownership version=1 "))
        .map(String::as_str)
        .expect("explicit-peer socket ownership report")
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct RunningDaemon {
    child: Child,
    address: SocketAddr,
    reports: Receiver<String>,
    route: Route,
    _scratch: Scratch,
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl RunningDaemon {
    /// DNSSEC is off for the unsigned fixture on both servers. The temporary
    /// trust anchor authenticates the TLS peer independently of that setting.
    fn start(peer: &Peer, route: Route) -> Self {
        let address = peer.address();
        let path = std::env::temp_dir().join(format!(
            "tdns-q046-{}-{}",
            std::process::id(),
            address.port()
        ));
        std::fs::create_dir(&path).unwrap();
        let scratch = Scratch(path);
        let config_path = scratch.0.join("config.json");
        let ca = scratch.0.join("ca.pem");
        if let Peer::Dot { pem, .. } = peer {
            std::fs::write(&ca, pem).unwrap();
        }
        let mut command = Command::new(DAEMON);
        command.args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--resource-report",
        ]);
        let pool =
            json!({"maxConnections": 1, "maxIdle": 1, "idleTimeoutMs": 10000, "maxAgeMs": 60000});
        match route {
            Route::Native | Route::Iterative => {
                let client_ms = if matches!(route, Route::Iterative) {
                    ITERATIVE_CLIENT_MS
                } else {
                    CLIENT_MS
                };
                let worker_ms = if matches!(route, Route::Iterative) {
                    ITERATIVE_WORKER_MS
                } else {
                    6000
                };
                let mut target =
                    json!({"mode": "udp", "address": address.to_string(), "validate": false});
                if matches!(route, Route::Iterative) {
                    target = json!({"mode":"iterative", "roots":["127.0.0.12"],
                        "source":"127.0.0.1", "validate":false});
                } else if matches!(peer, Peer::Dot { .. }) {
                    target["mode"] = json!("tls");
                    target["tls_name"] = json!("localhost");
                    target["connection_pool"] = pool;
                    command.env("SSL_CERT_FILE", &ca);
                }
                let config = json!({
                    "views": [{"clients": "127.0.0.1/32", "default": target}],
                    "limits": {"workers": 1, "queue": 50, "waiters": 16, "entries": 4, "cache_bytes": 8192,
                        "client_ms": client_ms, "worker_ms": worker_ms}
                });
                std::fs::write(&config_path, config.to_string()).unwrap();
                command.arg("--resolver-config").arg(&config_path);
            }
            Route::Explicit => {
                command.args([
                    "--resolver-active",
                    "1",
                    "--resolver-waiters",
                    "16",
                    "--forwarder-cache-entries",
                    "4",
                    "--dns-request-timeout-ms",
                    &CLIENT_MS.to_string(),
                ]);
                match peer {
                    Peer::Iterative { .. } => {
                        unreachable!("iterative route uses native configuration")
                    }
                    Peer::Udp { .. } => {
                        command.arg("--upstream-udp").arg(address.to_string());
                    }
                    Peer::Dot { .. } => {
                        let endpoint = format!("tls://localhost:{} ({address})", address.port());
                        let config = json!({"networkGroupMap": {"127.0.0.1":"local"},
                            "forwarders": [{"name": "secure", "forwarderProtocol": "tls",
                                "forwarderAddresses": [endpoint], "dnssecValidation": false, "connectionPool": pool}],
                            "groups": [{"name": "local", "forwardings": [{"domains": ["resource.fixture.example.com"],
                                "forwarders": ["secure"]}]}]});
                        std::fs::write(&config_path, config.to_string()).unwrap();
                        command
                            .arg("--forwarding-config")
                            .arg(&config_path)
                            .arg("--forwarding-ca")
                            .arg(&ca);
                    }
                }
            }
        }
        let mut child = command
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
        let mut daemon = Self {
            child,
            address: "127.0.0.1:0".parse().unwrap(),
            reports: report_rx,
            route,
            _scratch: scratch,
        };
        daemon.address = loop {
            let line = ready_rx
                .recv_timeout(REPORT_TIMEOUT)
                .unwrap_or_else(|error| {
                    panic!(
                        "daemon did not announce readiness: {error}; stderr={:?}",
                        daemon.reports.try_iter().collect::<Vec<_>>()
                    )
                });
            if let Some(address) = line.strip_prefix("DNS listening on ") {
                break address.parse().unwrap();
            }
        };
        daemon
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

    fn sample(&self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let line = self.reports.recv_timeout(REPORT_TIMEOUT).unwrap();
            let done = line.starts_with("process_descriptors version=");
            if line.starts_with("resource_budget version=")
                || line.starts_with("client_admission ")
                || line.starts_with("resource=")
                || line.starts_with("native_resource_budget ")
                || line.starts_with("native_socket_ownership ")
                || line.starts_with("hickory_cache_ownership ")
                || line.starts_with("forwarder_resource_budget ")
                || line.starts_with("explicit_peer_socket_ownership ")
                || line.starts_with("resource_unmeasured version=")
                || done
            {
                lines.push(line);
            }
            if done {
                break;
            }
        }
        lines
    }

    fn budget<'a>(&self, lines: &'a [String]) -> &'a str {
        lines
            .iter()
            .find(|line| line.starts_with(self.route.report()))
            .expect("active resource report")
    }

    fn until(&self, label: &str, predicate: impl Fn(&str) -> bool) -> Vec<String> {
        let deadline = Instant::now() + REPORT_TIMEOUT;
        loop {
            self.signal("-USR1");
            let lines = self.sample();
            let budget = self.budget(&lines);
            let sockets_drained = !matches!(self.route, Route::Native | Route::Iterative)
                || !has(budget, "flights", 0)
                || lines.iter().any(|line| {
                    line.starts_with("native_socket_ownership version=1 ")
                        && line.contains("quiescent=true")
                });
            if predicate(budget) && sockets_drained {
                return lines;
            }
            assert!(Instant::now() < deadline, "{label}: last sample {budget}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn shutdown_sample(&mut self) -> Vec<String> {
        self.signal("-TERM");
        let lines = self.sample();
        assert!(lines[0].contains("phase=shutdown"));
        assert!(self.budget(&lines).contains("quiescent=true"), "{lines:?}");
        let until = Instant::now() + REPORT_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success());
                return lines;
            }
            assert!(Instant::now() < until, "daemon exceeded shutdown budget");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn query(id: u16, name: &str) -> Message {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(format!("{name}.")).unwrap(),
        RecordType::A,
    ));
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

fn read_tcp(stream: &mut impl Read) -> Message {
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).unwrap();
    let mut frame = vec![0; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut frame).unwrap();
    Message::from_vec(&frame).unwrap()
}

fn answer(query: &Message) -> Message {
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = true;
    response.metadata.authoritative = true;
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    response.set_edns(edns);
    response.add_query(query.queries[0].clone());
    response.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        RData::A(A([192, 0, 2, 46].into())),
    ));
    response
}

fn receive_udp(client: &UdpSocket, id: u16, name: &str, ttl: u32) -> String {
    let mut buffer = [0; 2048];
    let length = client.recv(&mut buffer).unwrap();
    let response = Message::from_vec(&buffer[..length]).unwrap();
    assert_eq!(response.metadata.id, id);
    assert_eq!(response.metadata.message_type, MessageType::Response);
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert_eq!(response.queries, query(id, name).queries);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].ttl, ttl);
    assert_eq!(&response.answers[0].name, response.queries[0].name());
    assert_eq!(
        response.answers[0].data,
        RData::A(A([192, 0, 2, 46].into()))
    );
    digest_hex(&buffer[..length])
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

fn digest_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

/// Sample a live flight on both sides of each disconnect. TCP ingress awaits
/// the handler until its deadline, so closed clients can still own waiters.
/// Require zero waiters before the new UDP request is allowed to join.
fn held_lifecycle(mut peer: Peer, route: Route) -> Value {
    let (transport, name, id) = match &peer {
        Peer::Udp { .. } => ("udp", "held-udp.resource.fixture.example.com", 4604),
        Peer::Iterative { .. } => unreachable!("iterative route has its own lifecycle"),
        Peer::Dot { .. } => ("dot", "held.resource.fixture.example.com", 4602),
    };
    let mut daemon = RunningDaemon::start(&peer, route);
    let mut first = TcpStream::connect(daemon.address).unwrap();
    send_tcp(&mut first, &query(id, name));
    let held = peer.receive(name);
    let mut second = TcpStream::connect(daemon.address).unwrap();
    send_tcp(&mut second, &query(id + 1, name));
    thread::sleep(JOIN);
    let two_callers = daemon.until("two callers", |line| route.ownership(line, 2, 1));
    let expected_resolvers = match (route, transport) {
        (Route::Native, "udp") => 2,
        (Route::Native, "dot") => 1,
        _ => 0,
    };
    assert_eq!(
        field_usize(hickory_report(&two_callers), "ordinary_resolver_instances"),
        expected_resolvers,
    );
    if matches!(route, Route::Explicit) {
        let sockets = explicit_peer_socket_report(&two_callers);
        assert_eq!(
            field_usize(sockets, "udp_sockets"),
            usize::from(transport == "udp")
        );
        assert_eq!(field_usize(sockets, "tcp_streams"), 0);
        assert_eq!(field_usize(sockets, "tcp_connecting"), 0);
    }
    drop(first);
    thread::sleep(JOIN);
    let one = daemon.until("first disconnect", |line| route.ownership(line, 2, 1));
    drop(second);
    thread::sleep(DISCONNECTED);
    let none = daemon.until("both disconnected", |line| route.ownership(line, 0, 1));
    let rejoin = UdpSocket::bind("127.0.0.1:0").unwrap();
    rejoin.connect(daemon.address).unwrap();
    rejoin.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    rejoin.send(&query(id + 2, name).to_vec().unwrap()).unwrap();
    thread::sleep(JOIN);
    let joined = daemon.until("UDP rejoin", |line| route.ownership(line, 1, 1));
    peer.assert_quiet(Duration::from_millis(5));
    peer.release(&held);
    let reply = receive_udp(&rejoin, id + 2, name, 60);
    peer.assert_quiet(QUIET);
    let released = daemon.until("drained flight", |line| {
        route.ownership(line, 0, 0) && has(line, "cache_entries", 1)
    });
    rejoin.send(&query(id + 3, name).to_vec().unwrap()).unwrap();
    // More than half a second has elapsed since admission. Technitium
    // rounds the remaining TTL to 59 on the warm response.
    let warm = receive_udp(&rejoin, id + 3, name, 59);
    peer.assert_quiet(QUIET);
    let cached = daemon.until("warm cache", |line| {
        route.ownership(line, 0, 0) && has(line, "cache_entries", 1)
    });

    let mut result = json!({
        "transport": transport, "client_timeout_ms": CLIENT_MS,
        "join_observation_ms": JOIN.as_millis(), "cancel_observation_ms": DISCONNECTED.as_millis(),
        "quiet_ms": QUIET.as_millis(), "client_request_messages_sent": 3,
        "peer_queries": 1, "post_release_peer_queries": 0, "surviving_udp_reply": reply,
        "warm": {"reply": warm, "peer_queries": 0},
        "samples": {
            "two_callers": two_callers, "after_first_disconnect": one, "after_both_disconnect": none,
            "after_rejoin": joined, "after_peer_release": released, "after_warm": cached
        }
    });
    if matches!(peer, Peer::Dot { .. }) {
        // A cache hit alone cannot prove TLS reuse. Read a different question
        // on the existing stream and reject any new connection at the listener.
        let reuse_name = "reuse.resource.fixture.example.com";
        rejoin
            .send(&query(4610, reuse_name).to_vec().unwrap())
            .unwrap();
        let other = peer.receive(reuse_name);
        peer.release(&other);
        let wire = receive_udp(&rejoin, 4610, reuse_name, 60);
        peer.assert_quiet(QUIET);
        result["tls_reuse"] =
            json!({"accepted_connections": 1, "accepted_queries": 2, "reply": wire});
        result["samples"]["after_reuse"] = json!(daemon.until("idle after reuse", |line| {
            route.ownership(line, 0, 0) && has(line, "cache_entries", 2)
        }));
    }
    let shutdown = daemon.shutdown_sample();
    assert_eq!(
        field_usize(hickory_report(&shutdown), "ordinary_resolver_instances"),
        0,
    );
    if matches!(route, Route::Explicit) {
        let sockets = explicit_peer_socket_report(&shutdown);
        assert_eq!(field_usize(sockets, "udp_sockets"), 0);
        assert_eq!(field_usize(sockets, "tcp_streams"), 0);
        assert_eq!(field_usize(sockets, "tcp_connecting"), 0);
    }
    result["samples"]["after_shutdown"] = json!(shutdown);
    peer.assert_closed();
    result
}

fn deadline_lifecycle() -> Value {
    let mut peer = Peer::udp();
    let mut daemon = RunningDaemon::start(&peer, Route::Native);
    let name = "deadline.resource.fixture.example.com";
    let mut expiring = TcpStream::connect(daemon.address).unwrap();
    expiring.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    send_tcp(&mut expiring, &query(4620, name));
    let peer_query = peer.receive(name);
    thread::sleep(Duration::from_millis(600));
    let survivor = UdpSocket::bind("127.0.0.1:0").unwrap();
    survivor.connect(daemon.address).unwrap();
    survivor.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    survivor.send(&query(4621, name).to_vec().unwrap()).unwrap();
    let two_deadline_callers = daemon.until("survivor did not join the held flight", |line| {
        Route::Native.ownership(line, 2, 1)
    });
    let timeout_response = read_tcp(&mut expiring);
    assert_eq!(timeout_response.metadata.id, 4620);
    assert_eq!(
        timeout_response.metadata.response_code,
        ResponseCode::ServFail
    );
    let timeout_ede_codes = ede_codes(&timeout_response);
    assert_eq!(timeout_ede_codes, [0]);
    let survivor_waiting = daemon.until("expired caller ended survivor flight", |line| {
        Route::Native.ownership(line, 1, 1)
    });
    let rejoin = UdpSocket::bind("127.0.0.1:0").unwrap();
    rejoin.connect(daemon.address).unwrap();
    rejoin.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    rejoin.send(&query(4622, name).to_vec().unwrap()).unwrap();
    let after_deadline_rejoin = daemon.until("rejoin did not attach to survivor flight", |line| {
        Route::Native.ownership(line, 2, 1)
    });
    peer.assert_quiet(Duration::from_millis(5));
    peer.release(&peer_query);
    let survivor_reply = receive_udp(&survivor, 4621, name, 60);
    let rejoin_reply = receive_udp(&rejoin, 4622, name, 60);
    peer.assert_quiet(QUIET);
    let deadline_released = daemon.until("deadline flight did not drain", |line| {
        Route::Native.ownership(line, 0, 0) && has(line, "cache_entries", 1)
    });
    rejoin.send(&query(4623, name).to_vec().unwrap()).unwrap();
    let warm_reply = receive_udp(&rejoin, 4623, name, 59);
    peer.assert_quiet(QUIET);
    let deadline_shutdown = daemon.shutdown_sample();
    json!({
        "client_timeout_ms": CLIENT_MS,
        "survivor_start_delay_ms": 600,
        "first_rcode": "SERVFAIL",
        "first_ede_codes": timeout_ede_codes,
        "survivor_reply": survivor_reply,
        "rejoin_reply": rejoin_reply,
        "warm_reply": warm_reply,
        "survivor_rcode": "NOERROR",
        "rejoin_rcode": "NOERROR",
        "peer_queries": 1,
        "post_release_peer_queries": 0,
        "warm_lookup_post_release_peer_queries": 0,
        "samples": {
            "two_deadline_callers": two_deadline_callers,
            "survivor_waiting_after_deadline": survivor_waiting,
            "after_rejoin": after_deadline_rejoin,
            "after_peer_release": deadline_released,
            "after_shutdown": deadline_shutdown
        }
    })
}

/// Exercise the real iterative adapter with a private root peer. The root
/// answers minimized NS requests immediately and holds the terminal A answer
/// while TCP callers leave and a UDP caller rejoins the same flight.
fn iterative_lifecycle() -> Value {
    let mut peer = Peer::iterative();
    let mut daemon = RunningDaemon::start(&peer, Route::Iterative);
    daemon.signal("-USR1");
    let before_query = daemon.sample();
    let before_cache = hickory_report(&before_query);
    assert_eq!(field_usize(before_cache, "recursor_instances"), 1);
    assert_eq!(field_usize(before_cache, "ordinary_resolver_instances"), 0);
    assert_eq!(field_usize(before_cache, "validation_cache_capacity"), 0);
    assert_eq!(
        field_usize(before_cache, "mtl_ladder_cache_entry_capacity"),
        0
    );
    assert_eq!(field_usize(before_cache, "name_server_cache_entries"), 0);
    assert_eq!(field_usize(before_cache, "connection_cache_entries"), 0);
    let name = "native.resource.fixture.example.com";
    let started = Instant::now();
    let mut first = TcpStream::connect(daemon.address).unwrap();
    send_tcp(&mut first, &query(4600, name));
    let (held, bootstrap_qnames, peer_queries_before_release) = peer.receive_iterative_leaf(name);
    daemon.signal("-USR1");
    let during_query = daemon.sample();
    let active_cache = hickory_report(&during_query);
    assert_eq!(field_usize(active_cache, "recursor_instances"), 1);
    assert_eq!(field_usize(active_cache, "ordinary_resolver_instances"), 0);
    assert_eq!(field_usize(active_cache, "validation_cache_entries"), 0);
    assert_eq!(field_usize(active_cache, "mtl_ladder_cache_bytes"), 0);
    assert!(
        field_usize(active_cache, "name_server_cache_entries") > 0
            || field_usize(active_cache, "connection_cache_entries") > 0,
        "live iterative cache occupancy did not change: {active_cache}"
    );
    let mut second = TcpStream::connect(daemon.address).unwrap();
    send_tcp(&mut second, &query(4601, name));
    thread::sleep(JOIN);
    let two_callers = daemon.until("iterative two callers", |line| {
        Route::Iterative.ownership(line, 2, 1)
    });
    drop(first);
    thread::sleep(JOIN);
    let one = daemon.until("iterative first disconnect", |line| {
        Route::Iterative.ownership(line, 2, 1)
    });
    drop(second);
    thread::sleep(DISCONNECTED);
    let none = daemon.until("iterative disconnected callers", |line| {
        Route::Iterative.ownership(line, 2, 1)
    });
    let rejoin = UdpSocket::bind("127.0.0.1:0").unwrap();
    rejoin.connect(daemon.address).unwrap();
    rejoin.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
    rejoin.send(&query(4602, name).to_vec().unwrap()).unwrap();
    let joined = daemon.until("iterative UDP rejoin", |line| {
        Route::Iterative.ownership(line, 3, 1)
    });
    peer.assert_quiet(Duration::from_millis(5));
    if let Some(remaining) = started
        .checked_add(ITERATIVE_RELEASE_AFTER)
        .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
    {
        thread::sleep(remaining);
    }
    let release_after_ms = started.elapsed().as_millis();
    peer.release(&held);
    let reply = receive_udp(&rejoin, 4602, name, 60);
    peer.assert_quiet(QUIET);
    let released = daemon.until("iterative flight did not drain", |line| {
        Route::Iterative.ownership(line, 0, 0) && has(line, "cache_entries", 1)
    });
    rejoin.send(&query(4603, name).to_vec().unwrap()).unwrap();
    let warm = receive_udp(&rejoin, 4603, name, 59);
    peer.assert_quiet(QUIET);
    let cached = daemon.until("iterative warm cache", |line| {
        Route::Iterative.ownership(line, 0, 0) && has(line, "cache_entries", 1)
    });
    let shutdown = daemon.shutdown_sample();
    peer.assert_closed();
    json!({
        "client_timeout_ms": ITERATIVE_CLIENT_MS,
        "dns_request_timeout_ms": ITERATIVE_CLIENT_MS,
        "release_after_ms": release_after_ms,
        "join_observation_ms": JOIN.as_millis(),
        "cancel_observation_ms": DISCONNECTED.as_millis(),
        "quiet_ms": QUIET.as_millis(),
        "client_request_messages_sent": 3,
        "bootstrap_queries": bootstrap_qnames.len(),
        "bootstrap_query_names": bootstrap_qnames,
        "peer_queries_before_release": peer_queries_before_release,
        "peer_queries": peer_queries_before_release,
        "post_release_peer_queries": 0,
        "warm_peer_queries": 0,
        "surviving_udp_reply": reply,
        "warm_reply": warm,
        "samples": {
            "two_callers": two_callers,
            "after_first_disconnect": one,
            "after_both_disconnect": none,
            "after_rejoin": joined,
            "after_peer_release": released,
            "after_warm": cached,
            "after_shutdown": shutdown
        }
    })
}

#[test]
fn q046_candidate_resource_fields_and_native_lifecycles_match_the_paired_schedule() {
    let include_iterative = std::env::var_os("TDNS_Q046_INCLUDE_ITERATIVE").is_some();
    let mut capture = json!({
        "schema": if include_iterative {
                "q046-candidate-resource-capture-v7"
        } else {
            "q046-candidate-resource-capture-v2"
        },
        "case_id": "S01-RESOURCE-001",
        "capture_process_id": std::process::id(),
        "source_commit": std::env::var("TDNS_Q046_SOURCE_COMMIT").unwrap_or_else(|_| "uncommitted".into()),
        "input_sha256": digest_hex(&Sha256::digest(include_bytes!(
            "../../../evidence/material-improvements/original-resource-input.json"
        ))),
        "rustc": std::env::var("TDNS_Q046_RUSTC").ok(),
        "target": std::env::var("TDNS_Q046_TARGET").ok(),
        "lockfile_sha256": digest_hex(&Sha256::digest(include_bytes!("../../../Cargo.lock"))),
        "daemon_sha256": digest_hex(&Sha256::digest(std::fs::read(DAEMON).unwrap())),
        "native_udp": held_lifecycle(Peer::udp(), Route::Native),
        "native_dot": held_lifecycle(Peer::dot(), Route::Native),
        "explicit_udp": held_lifecycle(Peer::udp(), Route::Explicit),
        "explicit_dot": held_lifecycle(Peer::dot(), Route::Explicit),
        "deadline_rejoin": deadline_lifecycle(),
    });

    if include_iterative {
        capture["network_namespace"] = json!(
            std::fs::read_link("/proc/self/ns/net")
                .unwrap()
                .display()
                .to_string()
        );
        capture["iterative"] = json!(iterative_lifecycle());
    }

    if let Some(path) = std::env::var_os("TDNS_Q046_CAPTURE_PATH") {
        let path = PathBuf::from(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let mut bytes = serde_json::to_vec_pretty(&capture).unwrap();
        bytes.push(b'\n');
        std::fs::write(path, bytes).unwrap();
    }
}
