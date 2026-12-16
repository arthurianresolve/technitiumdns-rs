use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::{Name, RData, RecordType};
use serde::Deserialize;
use serde_json::{Value, json};
use tdns_policy::refresh::FeedCache;
use tdns_policy::{Action, FeedFormat};
use tdns_transport::feed::FeedUrl;

static SCRATCH_ID: AtomicU64 = AtomicU64::new(0);
const OLD: &str = "Mon, 14 Dec 2026 10:00:00 GMT";
const NEW: &str = "Mon, 14 Dec 2026 11:00:00 GMT";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        loop {
            let id = SCRATCH_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("tdns-blocking-{}-{id}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("blocking scratch: {error}"),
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

impl Daemon {
    fn start(config: &Path) -> (Self, SocketAddr) {
        Self::start_on(config, "127.0.0.1:0")
    }

    fn start_on(config: &Path, listen: &str) -> (Self, SocketAddr) {
        let child = Command::new(env!("CARGO_BIN_EXE_tdnsd"))
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                listen,
                "--blocking-config",
            ])
            .arg(config)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut daemon = Self(child);
        let out = daemon.0.stdout.take().unwrap();
        let (send, receive) = mpsc::channel();
        thread::spawn(move || {
            let address = BufReader::new(out)
                .lines()
                .map_while(Result::ok)
                .find_map(|line| line.strip_prefix("DNS listening on ")?.parse().ok());
            let _ = send.send(address);
        });
        let address = receive
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .expect("daemon failed before listening");
        (daemon, address)
    }

    fn stop(mut self) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success());
                return;
            }
            assert!(
                Instant::now() < deadline,
                "blocking daemon did not exit after SIGTERM"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct FeedReply {
    status: &'static str,
    modified: Option<&'static str>,
    body: String,
}

impl FeedReply {
    fn body(data: &str, modified: &'static str) -> Self {
        Self {
            status: "200 OK",
            modified: Some(modified),
            body: data.into(),
        }
    }

    fn status(status: &'static str) -> Self {
        Self {
            status,
            modified: None,
            body: String::new(),
        }
    }
}

struct FeedRequest {
    stage: usize,
    path: String,
    validator: Option<String>,
}

struct Peer {
    address: SocketAddr,
    stage: Arc<AtomicUsize>,
    observed: mpsc::Receiver<FeedRequest>,
    stop: Arc<AtomicBool>,
    server: Option<thread::JoinHandle<()>>,
}

impl Peer {
    fn start(response: impl Fn(&FeedRequest) -> FeedReply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stage = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (send, observed) = mpsc::channel();
        let current = Arc::clone(&stage);
        let stopping = Arc::clone(&stop);
        let server = thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        socket
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut reader = BufReader::new(socket);
                        let mut lines = (&mut reader).lines();
                        let Some(Ok(line)) = lines.next() else {
                            continue;
                        };
                        let path = line.split_whitespace().nth(1).unwrap().to_owned();
                        let validator = lines
                            .map_while(Result::ok)
                            .take_while(|line| !line.is_empty())
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("if-modified-since")
                                    .then(|| value.trim().to_owned())
                            });
                        let request = FeedRequest {
                            path,
                            validator,
                            stage: current.load(Ordering::Acquire),
                        };
                        let answer = response(&request);
                        let modified = answer
                            .modified
                            .map(|time| format!("Last-Modified: {time}\r\n"))
                            .unwrap_or_default();
                        let output = format!(
                            "HTTP/1.1 {}\r\n{modified}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                            answer.status,
                            answer.body.len(),
                            answer.body
                        );
                        let _ = reader.into_inner().write_all(output.as_bytes());
                        let _ = send.send(request);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("blocking feed peer: {error}"),
                }
            }
        });
        Self {
            address,
            stage,
            observed,
            stop,
            server: Some(server),
        }
    }

    fn wait_for(&self, stage: usize, path: &str) -> FeedRequest {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let observation = self
                .observed
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap();
            if observation.stage == stage && observation.path == path {
                return observation;
            }
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(server) = self.server.take() {
            let result = server.join();
            if !thread::panicking() {
                result.unwrap();
            }
        }
    }
}

fn configuration(peer: &Peer, feeds: &[&str], refresh: u32) -> Value {
    let feeds: Vec<_> = feeds
        .iter()
        .map(|feed| json!({"id":feed, "url": format!("http://{}/{feed}", peer.address)}))
        .collect();
    json!({
        "cache_directory":"feeds",
        "server_name":"fixture.example",
        "clients":["127.0.0.1/32"],
        "refresh_seconds": refresh,
        "feeds":feeds
    })
}

#[test]
fn invalid_blocking_policy_fails_before_cache_creation_and_readiness() {
    let scratch = Scratch::new();
    let path = scratch.0.join("policy.json");
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let config = json!({
        "cache_directory": "feeds",
        "feeds": [{"id": "core", "url": format!("http://{}/core?token=synthetic-secret", peer.local_addr().unwrap())}],
        "advanced": {"groups": [{"name": "broken", "block_regex": ["(?=unavailable)"]}]}
    });
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_tdnsd"))
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
                "--blocking-config",
            ])
            .arg(path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "invalid blocking policy did not exit"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert!(!status.success());
    assert!(!scratch.0.join("feeds").exists());
    assert!(matches!(peer.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock));
    let mut stdout = String::new();
    daemon
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(stdout.is_empty());
    let mut stderr = String::new();
    daemon
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.contains("invalid or unsupported blocking regular expression"));
    assert!(!stderr.contains("synthetic-secret"));
}

fn query(name: &str) -> Message {
    let mut packet = Message::new(600, MessageType::Query, OpCode::Query);
    packet.metadata.recursion_desired = true;
    packet.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    packet
}

fn udp(source: &str, addr: SocketAddr, packet: &[u8]) -> Message {
    let client = UdpSocket::bind(source).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.connect(addr).unwrap();
    client.send(packet).unwrap();
    let mut data = [0; 2048];
    let length = client.recv(&mut data).unwrap();
    Message::from_vec(&data[..length]).unwrap()
}

fn tcp(addr: SocketAddr, packet: &[u8]) -> Message {
    tcp_exchange(
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap(),
        packet,
    )
}

fn tcp_exchange(mut client: TcpStream, packet: &[u8]) -> Message {
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client
        .write_all(&u16::try_from(packet.len()).unwrap().to_be_bytes())
        .unwrap();
    client.write_all(packet).unwrap();
    let mut length = [0; 2];
    client.read_exact(&mut length).unwrap();
    let mut data = vec![0; usize::from(u16::from_be_bytes(length))];
    client.read_exact(&mut data).unwrap();
    Message::from_vec(&data).unwrap()
}

#[test]
#[ignore = "requires isolated scoped IPv6 sockets; run tools/transport/check_scoped_listener.sh"]
fn advanced_scoped_listener_reports_the_reference_group() {
    let outer = std::env::var("TDNS_SCOPED_OUTER_NS").unwrap();
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        Path::new(&outer)
    );
    let scope: u32 = std::env::var("TDNS_SCOPED_LOOPBACK_ID")
        .unwrap()
        .parse()
        .unwrap();
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-select-ipv6-inputs.json"
    ))
    .unwrap();
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-select-ipv6-reference.json"
    ))
    .unwrap();
    let cases = inputs["queries"].as_array().unwrap();
    let rows = reference["selections"].as_array().unwrap();
    assert_eq!(cases.len(), rows.len());
    let rule = &inputs["listener_rules"][0];
    let (listen_ip, rule_scope) = rule["address"].as_str().unwrap().rsplit_once('%').unwrap();
    let listen = format!("[{listen_ip}%{scope}]:55353");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let scratch = Scratch::new();
    let mut question = query("policy.lab.example.com.");
    question.queries[0].query_type = RecordType::TXT;
    let wire = question.to_vec().unwrap();

    for (case, expected) in cases.iter().zip(rows) {
        let id = case["id"].as_str().unwrap();
        assert_eq!(expected["id"], id);
        let (rule_ip, case_scope) = case["ip"].as_str().unwrap().rsplit_once('%').unwrap();
        let configured_scope = if case_scope == rule_scope {
            scope
        } else {
            scope + 1
        };
        let configured_port = if case["port"] == rule["port"] {
            55353
        } else {
            55354
        };
        let client = case["client"].as_str().unwrap();
        let source = format!("[{client}]:0");
        let config = scratch.0.join(format!("{id}.json"));
        let policy = json!({
            "cache_directory": "feeds",
            "clients": [format!("{client}/128")],
            "advanced": {
                "listeners": [{"endpoint": format!("[{rule_ip}%{configured_scope}]:{configured_port}"),
                               "group": "scoped-listener"}],
                "networks": [{"network":"2001:db8:1::/48", "group":"narrow6"}],
                "groups": [
                    {"name":"scoped-listener", "reporting":true, "block":["policy.lab.example.com"],
                     "response":{"kind":"nx_domain"}},
                    {"name":"narrow6", "reporting":true, "block":["policy.lab.example.com"],
                     "response":{"kind":"nx_domain"}}
                ]
            }
        });
        std::fs::write(&config, serde_json::to_vec(&policy).unwrap()).unwrap();
        let (daemon, address) = Daemon::start_on(&config, &listen);
        assert_eq!(address, listen.parse().unwrap());
        let stream = runtime.block_on(async {
            let client = tokio::net::TcpSocket::new_v6().unwrap();
            client.bind(source.parse().unwrap()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), client.connect(address))
                .await
                .unwrap()
                .unwrap()
                .into_std()
                .unwrap()
        });
        stream.set_nonblocking(false).unwrap();
        for (transport, response) in [
            ("udp", udp(&source, address, &wire)),
            ("tcp", tcp_exchange(stream, &wire)),
        ] {
            assert_eq!(response.metadata.id, question.metadata.id);
            assert_eq!(response.queries, question.queries);
            assert_eq!(response.metadata.response_code, ResponseCode::NoError);
            let reports: Vec<_> = response
                .answers
                .iter()
                .map(|record| {
                    let RData::TXT(text) = &record.data else {
                        panic!("expected a scoped listener TXT report")
                    };
                    String::from_utf8(text.txt_data.iter().flatten().copied().collect()).unwrap()
                })
                .collect();
            assert_eq!(json!(reports), expected["reports"], "{id} {transport}");
            println!("{id} {transport} {}", reports.join(" | "));
        }
        daemon.stop();
    }
}

#[test]
fn advanced_q023_reports_the_reference_group_over_udp() {
    let scratch = Scratch::new();
    let config = scratch.0.join("policy.json");
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-select-reference.json"
    ))
    .unwrap();
    let selected = fixture["selections"].as_array().unwrap();
    let mut configured = json!({
        "cache_directory": "feeds",
        "advanced": {
            "networks": [
                {"network":"127.0.0.0/8", "group":"broad4"},
                {"network":"127.0.0.64/26", "group":"narrow4"}
            ],
            "groups": [
                {"name":"broad4", "reporting":true, "block":["policy.lab.example.com"],
                 "response":{"kind":"nx_domain"}},
                {"name":"narrow4", "reporting":true, "block":["policy.lab.example.com"],
                 "allow":["allowed.policy.lab.example.com"], "response":{"kind":"nx_domain"}},
                {"name":"ip-wild", "reporting":true, "block":["policy.lab.example.com"],
                 "response":{"kind":"nx_domain"}}
            ]
        }
    });
    std::fs::write(&config, serde_json::to_vec(&configured).unwrap()).unwrap();
    let (daemon, address) = Daemon::start(&config);

    let check = |address, id, client, name| {
        let expected = selected
            .iter()
            .find(|row| row["snapshot"] == "wildcard-first" && row["id"] == id)
            .unwrap();
        let mut question = query(name);
        question.queries[0].query_type = RecordType::TXT;
        let response = udp(client, address, &question.to_vec().unwrap());
        assert_eq!(response.queries, question.queries);
        assert!(!response.metadata.recursion_available);
        let reports: Vec<_> = response
            .answers
            .iter()
            .map(|record| {
                let RData::TXT(text) = &record.data else {
                    panic!("expected a TXT report")
                };
                let bytes: Vec<_> = text.txt_data.iter().flatten().copied().collect();
                String::from_utf8(bytes).unwrap()
            })
            .collect();
        assert_eq!(json!(reports), expected["reports"], "{id}");
        let code = if expected["allowed"] == true {
            ResponseCode::Refused
        } else {
            ResponseCode::NoError
        };
        assert_eq!(response.metadata.response_code, code, "{id}");

        question.queries[0].query_type = RecordType::A;
        question.edns = Some(Edns::new());
        let response = udp(client, address, &question.to_vec().unwrap());
        let reports: Vec<_> = ede_report(&response)
            .into_iter()
            .map(|option| {
                let EdnsOption::Unknown(15, data) = option else {
                    panic!("expected an EDE option")
                };
                assert_eq!(&data[..2], &15u16.to_be_bytes());
                str::from_utf8(&data[2..]).unwrap()
            })
            .collect();
        assert_eq!(json!(reports), expected["reports"], "{id} EDNS");
    };
    for (id, client, name) in [
        ("ipv4-broad", "127.0.0.5:0", "policy.lab.example.com."),
        ("ipv4-narrow", "127.0.0.70:0", "policy.lab.example.com."),
        (
            "allow-by-group",
            "127.0.0.70:0",
            "allowed.policy.lab.example.com.",
        ),
        (
            "same-name-other-group",
            "127.0.0.5:0",
            "allowed.policy.lab.example.com.",
        ),
    ] {
        check(address, id, client, name);
    }
    daemon.stop();

    configured["advanced"]["listeners"] = json!([{"endpoint":"127.0.0.1:0", "group":"ip-wild"}]);
    std::fs::write(&config, serde_json::to_vec(&configured).unwrap()).unwrap();
    let (daemon, restarted) = Daemon::start(&config);
    check(
        restarted,
        "ip-port-changed",
        "127.0.0.70:0",
        "policy.lab.example.com.",
    );
    daemon.stop();
}

fn observe(addr: SocketAddr, name: &str, expected: ResponseCode) {
    observe_on("127.0.0.1:0", addr, name, expected);
}

fn observe_on(client: &str, addr: SocketAddr, name: &str, expected: ResponseCode) {
    let request = query(name).to_vec().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let answer = udp(client, addr, &request);
        if answer.metadata.response_code == expected {
            assert!(!answer.metadata.recursion_available);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{name}: expected {expected:?}, got {:?}",
            answer.metadata.response_code
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Deserialize)]
struct AdvancedWire {
    packets: Vec<AdvancedPacket>,
}

#[derive(Clone, Deserialize)]
struct AdvancedPacket {
    id: u16,
    group: String,
    allowed: bool,
    query_hex: String,
    response_hex: Option<String>,
}

#[test]
fn advanced_q023_matches_original_app_replies_and_feed_precedence() {
    let scratch = Scratch::new();
    let path = scratch.0.join("policy.json");
    let input: Value = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-wire-inputs.json"
    ))
    .unwrap();
    let (daemon, address, _peer) = start_advanced_fixture(&input, &path);
    for name in [
        "feed-marker.lab.example.com.",
        "only-adblock.lab.example.com.",
    ] {
        observe(address, name, ResponseCode::NoError);
    }
    observe_on(
        "127.0.0.3:0",
        address,
        "second-marker.lab.example.com.",
        ResponseCode::NXDomain,
    );
    observe(
        address,
        "allowed.shared.lab.example.com.",
        ResponseCode::Refused,
    );
    let baseline: AdvancedWire = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-wire-reference.json"
    ))
    .unwrap();
    compare_advanced_fixture(address, &input, baseline);
    daemon.stop();
}

#[test]
fn advanced_q023_matches_original_regex_order_and_attribution() {
    let scratch = Scratch::new();
    let path = scratch.0.join("policy.json");
    let input: Value = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-regex-inputs.json"
    ))
    .unwrap();
    let baseline: AdvancedWire = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-regex-reference.json"
    ))
    .unwrap();
    let (daemon, address, _peer) = start_advanced_fixture(&input, &path);
    for id in [510, 513, 514, 518] {
        let case = baseline.packets.iter().find(|case| case.id == id).unwrap();
        let expected = Message::from_vec(&hex(case.response_hex.as_deref().unwrap())).unwrap();
        wait_for_advanced_ede(address, &hex(&case.query_hex), &expected);
    }
    observe(
        address,
        "allowfeed.feed123.lab.example.com.",
        ResponseCode::Refused,
    );
    compare_advanced_fixture(address, &input, baseline);
    daemon.stop();
}

#[test]
fn advanced_q023_reports_the_remaining_feed_after_removal() {
    let input: Value = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-report-inputs.json"
    ))
    .unwrap();
    let mut baseline: AdvancedWire = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-report-reference.json"
    ))
    .unwrap();
    assert_eq!(baseline.packets.len(), 8);
    let after = baseline.packets.split_off(4);
    for (removed, packets) in [(None, baseline.packets), (Some("alpha"), after)] {
        let scratch = Scratch::new();
        let mut snapshot = input.clone();
        snapshot["queries"]
            .as_array_mut()
            .unwrap()
            .retain(|query| query["removed_feed"].as_str() == removed);
        if let Some(id) = removed {
            let config = &mut snapshot["config"];
            config["feeds"]
                .as_array_mut()
                .unwrap()
                .retain(|feed| feed["id"] != id);
            for group in config["advanced"]["groups"].as_array_mut().unwrap() {
                group["feeds"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|feed| feed["id"] != id);
            }
        }
        let (daemon, address, _peer) =
            start_advanced_fixture(&snapshot, &scratch.0.join("policy.json"));
        for case in [&packets[1], &packets[3]] {
            let expected = Message::from_vec(&hex(case.response_hex.as_deref().unwrap())).unwrap();
            wait_for_advanced_ede(address, &hex(&case.query_hex), &expected);
        }
        compare_advanced_fixture(address, &snapshot, AdvancedWire { packets });
        daemon.stop();
    }
}

#[test]
fn advanced_q023_report_mode_changes_only_the_reference_fields() {
    let input: Value = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-report-mode-inputs.json"
    ))
    .unwrap();
    let baseline: AdvancedWire = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-report-mode-reference.json"
    ))
    .unwrap();
    let queries = input["queries"].as_array().unwrap();
    assert_eq!(baseline.packets.len(), queries.len());
    for reporting in [true, false] {
        let scratch = Scratch::new();
        let mut snapshot = input.clone();
        snapshot["config"]["advanced"]["groups"][0]["reporting"] = json!(reporting);
        snapshot["queries"] = json!(
            queries
                .iter()
                .filter(|query| query["reporting"] == reporting)
                .collect::<Vec<_>>()
        );
        let (daemon, address, _peer) =
            start_advanced_fixture(&snapshot, &scratch.0.join("policy.json"));
        observe(address, "shared.lab.example.com.", ResponseCode::NoError);
        let packets = baseline
            .packets
            .iter()
            .zip(queries)
            .filter(|(_, query)| query["reporting"] == reporting)
            .map(|(packet, _)| packet.clone())
            .collect::<Vec<_>>();
        assert_eq!(packets.len(), 4);
        compare_advanced_fixture(address, &snapshot, AdvancedWire { packets });
        daemon.stop();
    }
}

fn wait_for_advanced_ede(address: SocketAddr, packet: &[u8], expected: &Message) {
    let reports = ede_report(expected);
    assert!(!reports.is_empty());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let response = udp("127.0.0.1:0", address, packet);
        if ede_report(&response) == reports {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "feed marker {} not ready",
            expected.metadata.id
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn start_advanced_fixture(input: &Value, path: &Path) -> (Daemon, SocketAddr, Peer) {
    let mut config = input["config"].clone();
    let bodies = input["feed_bodies"].clone();
    let peer = Peer::start(move |request| {
        let (path, _) = request.path.split_once('?').unwrap();
        FeedReply::body(bodies[path.trim_start_matches('/')].as_str().unwrap(), OLD)
    });
    for feed in config["feeds"].as_array_mut().unwrap() {
        feed["report_url"] = feed["url"].clone();
        feed["url"] = json!(format!(
            "http://{}/{}?access=synthetic-secret",
            peer.address,
            feed["id"].as_str().unwrap()
        ));
    }
    std::fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
    let (daemon, address) = Daemon::start(path);
    (daemon, address, peer)
}

fn compare_advanced_fixture(address: SocketAddr, input: &Value, baseline: AdvancedWire) {
    let queries = input["queries"].as_array().unwrap();
    let groups = input["config"]["advanced"]["groups"].as_array().unwrap();
    assert_eq!(baseline.packets.len(), queries.len());
    for (case, input) in baseline.packets.iter().zip(queries) {
        assert_eq!(u64::from(case.id), input["id"].as_u64().unwrap());
        let client: IpAddr = input["client"].as_str().unwrap().parse().unwrap();
        let request = hex(&case.query_hex);
        let received = udp(&SocketAddr::new(client, 0).to_string(), address, &request);
        if input["client"] == "127.0.0.1" {
            assert_eq!(received, tcp(address, &request), "case {} UDP/TCP", case.id);
        }
        assert!(!received.metadata.recursion_available);
        let Some(expected_wire) = &case.response_hex else {
            assert_eq!(received.metadata.response_code, ResponseCode::Refused);
            assert!(received.answers.is_empty());
            assert!(ede_report(&received).is_empty());
            continue;
        };
        assert!(!case.allowed);
        let mut expected = Message::from_vec(&hex(expected_wire)).unwrap();
        // The policy-only daemon has no recursive upstream.
        let group = groups
            .iter()
            .find(|group| group["name"] == case.group)
            .unwrap();
        assert_eq!(
            expected.metadata.recursion_available,
            !group["reporting"].as_bool().unwrap()
        );
        expected.metadata.recursion_available = false;
        // The standalone app's TXT report acquires an empty OPT at the client boundary.
        if expected.queries[0].query_type == RecordType::TXT
            && expected.edns.is_none()
            && Message::from_vec(&request).unwrap().edns.is_some()
        {
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            expected.edns = Some(edns);
        }
        assert_eq!(
            ede_report(&received),
            ede_report(&expected),
            "case {} EDE",
            case.id
        );
        assert_eq!(received, expected, "case {} ({})", case.id, case.group);
    }
}

fn hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
        .collect()
}

#[derive(Deserialize)]
struct Captured {
    packets: Vec<WireCase>,
}

#[derive(Deserialize)]
struct WireCase {
    query_hex: String,
    udp_hex: String,
    tcp_hex: String,
}

#[test]
fn core_blocking_matches_pinned_udp_and_tcp_answers_with_policy_only_ra() {
    let scratch = Scratch::new();
    let config = scratch.0.join("policy.json");
    let input: Value =
        serde_json::from_str(include_str!("../../../evidence/s04/core-wire-inputs.json")).unwrap();
    let feed = input["feed"].as_str().unwrap().to_owned();
    let peer = Peer::start(move |request| match request.path.as_str() {
        "/exceptions" => FeedReply::body(
            "exception.blocked.lab.example.com\n@@||allow-feed-control.lab.example.com^\n",
            OLD,
        ),
        _ => FeedReply::body(&feed, OLD),
    });
    let mut configured = configuration(&peer, &["wire", "exceptions"], 3600);
    configured["feeds"][1]["mode"] = json!("allow");
    std::fs::write(&config, serde_json::to_vec(&configured).unwrap()).unwrap();
    let (daemon, addr) = Daemon::start(&config);
    observe(addr, "blocked.lab.example.com.", ResponseCode::NXDomain);
    observe(
        addr,
        "allow-feed-control.lab.example.com.",
        ResponseCode::NXDomain,
    );
    observe(
        addr,
        "child.exception.blocked.lab.example.com.",
        ResponseCode::Refused,
    );
    let captured: Captured = serde_json::from_str(include_str!(
        "../../../evidence/s04/core-wire-reference.json"
    ))
    .unwrap();
    assert_eq!(captured.packets.len(), 5);
    for case in captured.packets {
        let query = hex(&case.query_hex);
        for (original, observed) in [
            (&case.udp_hex, udp("127.0.0.1:0", addr, &query)),
            (&case.tcp_hex, tcp(addr, &query)),
        ] {
            let mut reference = Message::from_vec(&hex(original)).unwrap();
            assert!(reference.metadata.recursion_available);
            reference.metadata.recursion_available = false;
            assert_eq!(
                observed.queries[0].name.to_ascii(),
                reference.queries[0].name.to_ascii()
            );
            assert_eq!(observed, reference);
        }
    }
    let mut packet = query("blocked.lab.example.com.");
    let expected = ResponseCode::Refused;
    assert_eq!(
        udp("127.0.0.2:0", addr, &packet.to_vec().unwrap())
            .metadata
            .response_code,
        expected
    );
    packet.metadata.recursion_desired = false;
    assert_eq!(
        udp("127.0.0.1:0", addr, &packet.to_vec().unwrap())
            .metadata
            .response_code,
        expected
    );
    packet.metadata.recursion_desired = true;
    packet.queries[0].name =
        Name::from_labels([b"embedded.blocked".as_slice(), b"lab", b"example", b"com"]).unwrap();
    assert_eq!(
        udp("127.0.0.1:0", addr, &packet.to_vec().unwrap())
            .metadata
            .response_code,
        expected
    );
    packet.queries[0].name = Name::from_labels([
        b"embedded.dot".as_slice(),
        b"blocked",
        b"lab",
        b"example",
        b"com",
    ])
    .unwrap();
    assert_eq!(
        udp("127.0.0.1:0", addr, &packet.to_vec().unwrap())
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );
    daemon.stop();
}

#[test]
fn core_q022_serves_last_valid_rules_through_refresh_and_restart() {
    q022_replay_through_daemon(false);
}

#[test]
fn advanced_q022_serves_last_valid_rules_through_refresh_and_restart() {
    q022_replay_through_daemon(true);
}

fn q022_replay_through_daemon(advanced: bool) {
    let scratch = Scratch::new();
    let config = scratch.0.join("policy.json");
    let input: Value = serde_json::from_str(include_str!(
        "../../../evidence/s04/list-refresh-inputs.json"
    ))
    .unwrap();
    let peer = Peer::start(move |request| {
        match (
            request.path.as_str(),
            request.stage,
            request.validator.as_deref(),
        ) {
            ("/a", 0, None) => FeedReply::body(input["a_initial"].as_str().unwrap(), OLD),
            ("/b", 0, None) => FeedReply::body(input["b_initial"].as_str().unwrap(), OLD),
            ("/a", 1.., Some(OLD)) => FeedReply::body(input["a_update"].as_str().unwrap(), NEW),
            ("/b", 1, _) => FeedReply::status("503 Service Unavailable"),
            ("/b", 2, _) => {
                FeedReply::body(input["variants"]["invalid"]["body"].as_str().unwrap(), NEW)
            }
            ("/b", 3, None) => {
                FeedReply::body("||b-new.lab.example.com^\n||shared.lab.example.com^\n", NEW)
            }
            ("/a", 4, None) => FeedReply::body(input["a_update"].as_str().unwrap(), NEW),
            ("/b", 4, _) => FeedReply::status("503 Service Unavailable"),
            _ => FeedReply::status("304 Not Modified"),
        }
    });
    let mut configured = refresh_configuration(&peer, advanced);
    let save = |config_value: &Value| {
        std::fs::write(&config, serde_json::to_vec(config_value).unwrap()).unwrap();
    };
    save(&configured);
    let (first, addr) = Daemon::start(&config);
    let blocked = ResponseCode::NXDomain;
    let pass = ResponseCode::Refused;
    observe(addr, "a-old.lab.example.com.", blocked);
    observe(addr, "b-old.lab.example.com.", blocked);
    observe(addr, "a-new.lab.example.com.", pass);
    peer.stage.store(1, Ordering::Release);
    assert_eq!(peer.wait_for(1, "/b").validator.as_deref(), Some(OLD));
    observe(addr, "a-new.lab.example.com.", blocked);
    observe(addr, "a-old.lab.example.com.", pass);
    observe(addr, "b-old.lab.example.com.", blocked);
    peer.stage.store(2, Ordering::Release);
    assert_eq!(peer.wait_for(2, "/b").validator.as_deref(), Some(OLD));
    assert_eq!(peer.wait_for(2, "/b").validator.as_deref(), Some(OLD));
    observe(addr, "child.b-old.lab.example.com.", blocked);
    observe(addr, "shared.lab.example.com.", blocked);
    first.stop();

    while peer.observed.try_recv().is_ok() {}
    configured["refresh_seconds"] = json!(3600);
    save(&configured);
    let (second, restarted) = Daemon::start(&config);
    observe(restarted, "a-new.lab.example.com.", blocked);
    observe(restarted, "a-old.lab.example.com.", pass);
    observe(restarted, "child.b-old.lab.example.com.", blocked);
    observe(restarted, "shared.lab.example.com.", blocked);
    if advanced {
        observe_on("127.0.0.2:0", restarted, "a-new.lab.example.com.", blocked);
        observe_on(
            "127.0.0.2:0",
            restarted,
            "child.b-old.lab.example.com.",
            pass,
        );
    }
    assert!(matches!(
        peer.observed.recv_timeout(Duration::from_millis(150)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    second.stop();

    let b_cache = std::fs::read_dir(scratch.0.join("feeds"))
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| entry.file_name().to_string_lossy().starts_with("b."))
        .unwrap();
    std::fs::write(b_cache.path(), b"truncated file").unwrap();
    peer.stage.store(3, Ordering::Release);
    let (third, recovered) = Daemon::start(&config);
    assert_eq!(peer.wait_for(3, "/b").validator, None);
    observe(recovered, "a-new.lab.example.com.", blocked);
    observe(recovered, "b-new.lab.example.com.", blocked);
    observe(recovered, "child.b-old.lab.example.com.", pass);
    third.stop();

    configured["cache_directory"] = json!("empty-cache");
    save(&configured);
    peer.stage.store(4, Ordering::Release);
    let (fourth, cold) = Daemon::start(&config);
    assert_eq!(peer.wait_for(4, "/b").validator, None);
    observe(cold, "a-new.lab.example.com.", blocked);
    observe(cold, "b-new.lab.example.com.", pass);
    fourth.stop();
}

#[derive(Deserialize)]
struct RefreshSchedule {
    a_initial: String,
    a_update: String,
    b_initial: String,
    variants: BTreeMap<String, RefreshVariant>,
}

#[derive(Clone, Deserialize)]
struct RefreshVariant {
    initial: u16,
    update: u16,
    body: Option<String>,
}

#[derive(Deserialize)]
struct RefreshReference {
    states: Vec<RefreshState>,
}

#[derive(Deserialize)]
struct RefreshState {
    backend: String,
    variant: String,
    stage: String,
    files: [RefreshFile; 2],
    matched: Vec<RefreshMatch>,
}

#[derive(Deserialize)]
struct RefreshFile {
    feed: char,
    digest: Option<String>,
    modified: Option<String>,
}

#[derive(Deserialize)]
struct RefreshMatch {
    name: String,
    sources: Vec<char>,
}

#[test]
fn core_q022_replays_all_reference_refresh_variants() {
    replay_refresh_matrix("core", FeedFormat::Core(Action::Block));
}

#[test]
fn advanced_q022_replays_all_reference_refresh_variants() {
    replay_refresh_matrix("advanced", FeedFormat::AdvancedAdblock);
}

fn replay_refresh_matrix(backend: &str, format: FeedFormat) {
    let input: RefreshSchedule = serde_json::from_str(include_str!(
        "../../../evidence/s04/list-refresh-inputs.json"
    ))
    .unwrap();
    let reference: RefreshReference = serde_json::from_str(include_str!(
        "../../../evidence/s04/list-refresh-reference.json"
    ))
    .unwrap();
    assert_eq!(input.variants.len(), 7);
    for (name, variant) in &input.variants {
        let state = |stage| {
            reference
                .states
                .iter()
                .find(|state| {
                    state.backend == backend && state.variant == *name && state.stage == stage
                })
                .unwrap()
        };
        let [initial, updated, restart] = [state("initial"), state("updated"), state("restart")];
        let retained = matches!(name.as_str(), "empty" | "invalid");
        let expected = if retained {
            [initial, initial, initial]
        } else {
            [initial, updated, restart]
        };
        let scratch = Scratch::new();
        let config_path = scratch.0.join("policy.json");
        let a_initial = input.a_initial.clone();
        let a_update = input.a_update.clone();
        let b_initial = input.b_initial.clone();
        let schedule = variant.clone();
        let peer = Peer::start(
            move |request| match (request.path.as_str(), request.stage) {
                ("/a", 0) => FeedReply::body(&a_initial, OLD),
                ("/a", 1) if request.validator.as_deref() == Some(OLD) => {
                    FeedReply::body(&a_update, NEW)
                }
                ("/a", _) => FeedReply::status("304 Not Modified"),
                ("/b", 0) => refresh_response(schedule.initial, &b_initial, OLD),
                ("/b", 1) => {
                    let body = match schedule.body.as_deref() {
                        Some("initial") => b_initial.as_str(),
                        Some(body) => body,
                        None => "",
                    };
                    refresh_response(schedule.update, body, NEW)
                }
                ("/b", _) => FeedReply::status("503 Service Unavailable"),
                _ => panic!("unknown synthetic feed {}", request.path),
            },
        );
        let mut config = refresh_configuration(&peer, backend == "advanced");
        let save = |config: &Value| {
            std::fs::write(&config_path, serde_json::to_vec(config).unwrap()).unwrap();
        };
        save(&config);
        let (first, addr) = Daemon::start(&config_path);
        assert_eq!(peer.wait_for(0, "/b").validator, None, "{backend} {name}");
        observe(addr, "a-old.lab.example.com.", ResponseCode::NXDomain);
        if variant.initial == 200 {
            observe(addr, "b-old.lab.example.com.", ResponseCode::NXDomain);
        }
        check_refresh_state(&scratch.0, &peer, addr, format, initial, expected[0]);

        peer.stage.store(1, Ordering::Release);
        let prior = (variant.initial == 200).then_some(OLD);
        assert_eq!(
            peer.wait_for(1, "/b").validator.as_deref(),
            prior,
            "{backend} {name}"
        );
        let changed = variant.update == 200 && !retained;
        let validator = if changed { Some(NEW) } else { prior };
        // A second request observes the validator after completion of the first refresh.
        assert_eq!(
            peer.wait_for(1, "/b").validator.as_deref(),
            validator,
            "{backend} {name}"
        );
        observe(addr, "a-new.lab.example.com.", ResponseCode::NXDomain);
        check_refresh_state(&scratch.0, &peer, addr, format, updated, expected[1]);
        first.stop();

        while peer.observed.try_recv().is_ok() {}
        peer.stage.store(2, Ordering::Release);
        config["refresh_seconds"] = json!(3600);
        save(&config);
        let (second, addr) = Daemon::start(&config_path);
        if prior.is_none() {
            let retry = peer.observed.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(
                (retry.stage, retry.path.as_str(), retry.validator),
                (2, "/b", None)
            );
        }
        check_refresh_state(&scratch.0, &peer, addr, format, restart, expected[2]);
        assert!(
            matches!(
                peer.observed.recv_timeout(Duration::from_millis(150)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "{backend} {name}"
        );
        second.stop();
    }
}

fn refresh_response(status: u16, body: &str, modified: &'static str) -> FeedReply {
    match status {
        200 => FeedReply::body(body, modified),
        304 => FeedReply::status("304 Not Modified"),
        503 => FeedReply::status("503 Service Unavailable"),
        _ => panic!("unexpected refresh status {status}"),
    }
}

fn refresh_configuration(peer: &Peer, advanced: bool) -> Value {
    let mut config = configuration(peer, &["a", "b"], 1);
    config["reporting"] = json!(true);
    if advanced {
        for feed in config["feeds"].as_array_mut().unwrap() {
            feed["format"] = json!("advanced_adblock");
        }
        config["clients"] = json!(["127.0.0.0/8"]);
        let groups = [("both", vec!["a", "b"]), ("a-only", vec!["a"]), ("b-only", vec!["b"])]
            .into_iter()
            .map(|(name, ids)| {
                let feeds: Vec<_> = ids.into_iter().map(|id| json!({"id": id})).collect();
                json!({"name": name, "reporting": true, "feeds": feeds, "response": {"kind": "nx_domain"}})
            }).collect::<Vec<_>>();
        config["advanced"] = json!({
            "networks": [
                {"network":"127.0.0.0/8", "group":"both"},
                {"network":"127.0.0.2/32", "group":"a-only"},
                {"network":"127.0.0.3/32", "group":"b-only"}
            ],
            "groups": groups
        });
    }
    config
}

fn check_refresh_state(
    directory: &Path,
    peer: &Peer,
    address: SocketAddr,
    format: FeedFormat,
    a: &RefreshState,
    b: &RefreshState,
) {
    let context = format!("{} {} {}", a.backend, a.variant, a.stage);
    for (id, reference) in [('A', &a.files[0]), ('B', &b.files[1])] {
        assert_eq!(reference.feed, id, "{context}");
        let slot = id.to_ascii_lowercase();
        let url: FeedUrl = format!("http://{}/{slot}", peer.address).parse().unwrap();
        let (cache, rejected) = FeedCache::open_for_source(
            directory.join("feeds").join(slot.to_string()),
            format,
            16 * 1024,
            url.digest(),
        )
        .unwrap();
        assert!(rejected.is_none(), "{context} {id}: {rejected:?}");
        assert_eq!(
            cache.published().map(|entry| entry.digest().to_vec()),
            reference.digest.as_deref().map(hex),
            "{context} {id}"
        );
        let modified = reference.modified.as_deref().map(|value| match value {
            "2026-12-14T10:00:00.0000000Z" => 1_797_242_400,
            "2026-12-14T11:00:00.0000000Z" => 1_797_246_000,
            _ => panic!("unexpected reference validator {value}"),
        });
        assert_eq!(
            cache
                .published()
                .and_then(|entry| entry.last_modified())
                .map(|value| value.duration_since(UNIX_EPOCH).unwrap().as_secs()),
            modified,
            "{context} {id}"
        );
    }
    assert_eq!(a.matched.len(), 7);
    assert_eq!(a.matched.len(), b.matched.len());
    for (a_match, b_match) in a.matched.iter().zip(&b.matched) {
        assert_eq!(a_match.name, b_match.name, "{context}");
        let matched_a = a_match.sources.contains(&'A');
        let matched_b = b_match.sources.contains(&'B');
        let domain = &a_match.name;
        let rule = domain.strip_prefix("child.").unwrap_or(domain);
        let mut packet = query(domain);
        packet.edns = Some(Edns::new());
        let packet = packet.to_vec().unwrap();
        let assert_sources = |client, reports: Vec<String>| {
            let reply = udp(client, address, &packet);
            let code = if reports.is_empty() {
                ResponseCode::Refused
            } else {
                ResponseCode::NXDomain
            };
            assert_eq!(
                reply.metadata.response_code, code,
                "{context} {domain} {client}"
            );
            let ede: Vec<_> = reports
                .iter()
                .map(|text| {
                    EdnsOption::Unknown(15, [b"\0\x0f".as_slice(), text.as_bytes()].concat())
                })
                .collect();
            assert_eq!(
                ede_report(&reply),
                ede.iter().collect::<Vec<_>>(),
                "{context} {domain} {client}"
            );
        };
        if a.backend == "advanced" {
            let report = |group, id| {
                format!("source=advanced-blocking-app; group={group}; feedId={id}; domain={rule}")
            };
            let winner = matched_a.then_some('a').or(matched_b.then_some('b'));
            assert_sources(
                "127.0.0.1:0",
                winner.map(|id| report("both", id)).into_iter().collect(),
            );
            assert_sources(
                "127.0.0.2:0",
                matched_a
                    .then(|| report("a-only", 'a'))
                    .into_iter()
                    .collect(),
            );
            assert_sources(
                "127.0.0.3:0",
                matched_b
                    .then(|| report("b-only", 'b'))
                    .into_iter()
                    .collect(),
            );
        } else {
            let reports = [('a', matched_a), ('b', matched_b)]
                .into_iter()
                .filter(|(_, matches)| *matches)
                .map(|(id, _)| format!("source=block-list-zone; feedId={id}; domain={rule}"))
                .collect();
            assert_sources("127.0.0.1:0", reports);
        }
    }
}

#[derive(Deserialize)]
struct CapturedReports {
    reports: Vec<ReportCase>,
}

#[derive(Deserialize)]
struct ReportCase {
    packet: WireCase,
}

fn ede_report(message: &Message) -> Vec<&hickory_proto::rr::rdata::opt::EdnsOption> {
    use hickory_proto::rr::rdata::opt::EdnsCode;
    message
        .edns
        .as_ref()
        .map(|edns| edns.options().get_all(EdnsCode::Unknown(15)))
        .unwrap_or_default()
}

fn wait_for_reports(addr: SocketAddr, packet: &[u8], count: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let response = udp("127.0.0.1:0", addr, packet);
        if ede_report(&response).len() == count {
            assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {count} blocking reports"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn core_q023_report_mode_changes_only_the_reference_fields() {
    let input: Value = serde_json::from_str(include_str!(
        "../../../evidence/s04/core-report-mode-inputs.json"
    ))
    .unwrap();
    let captured: CapturedReports = serde_json::from_str(include_str!(
        "../../../evidence/s04/core-report-mode-reference.json"
    ))
    .unwrap();
    let queries = input["queries"].as_array().unwrap();
    assert_eq!(captured.reports.len(), queries.len());
    let sources = input["sources"].as_object().unwrap().clone();
    let peer = Peer::start(move |request| {
        let url = format!("http://{}.fixture.example/core.txt", &request.path[1..]);
        FeedReply::body(sources.get(&url).unwrap().as_str().unwrap(), OLD)
    });
    for reporting in [true, false] {
        let scratch = Scratch::new();
        let config = scratch.0.join("policy.json");
        let policy = json!({
            "cache_directory":"feeds", "server_name":input["server_domain"], "reporting":reporting,
            "feeds":[
                {"id":"a", "url":format!("http://{}/a", peer.address), "report_url":"http://a.fixture.example/core.txt"},
                {"id":"b", "url":format!("http://{}/b", peer.address), "report_url":"http://b.fixture.example/core.txt"}
            ]
        });
        std::fs::write(&config, serde_json::to_vec(&policy).unwrap()).unwrap();
        let (daemon, address) = Daemon::start(&config);
        for marker in [
            "alpha-marker.lab.example.com.",
            "bravo-marker.lab.example.com.",
        ] {
            observe(address, marker, ResponseCode::NXDomain);
        }
        let mut compared = 0;
        for (case, query) in captured.reports.iter().zip(queries) {
            if query["reporting"] != reporting {
                continue;
            }
            let request = hex(&case.packet.query_hex);
            for (wire, observed) in [
                (&case.packet.udp_hex, udp("127.0.0.1:0", address, &request)),
                (&case.packet.tcp_hex, tcp(address, &request)),
            ] {
                let mut expected = Message::from_vec(&hex(wire)).unwrap();
                assert_eq!(
                    u64::from(expected.metadata.id),
                    query["id"].as_u64().unwrap()
                );
                assert_eq!(expected.metadata.recursion_available, !reporting);
                expected.metadata.recursion_available = false;
                assert_eq!(ede_report(&observed), ede_report(&expected));
                assert_eq!(
                    observed, expected,
                    "Core report mode case {}",
                    expected.metadata.id
                );
                compared += 1;
            }
        }
        assert_eq!(compared, 8);
        daemon.stop();
    }
}

#[test]
fn core_q023_reports_the_winning_sources_and_hides_download_urls() {
    let scratch = Scratch::new();
    let config = scratch.0.join("policy.json");
    let captured: CapturedReports = serde_json::from_str(include_str!(
        "../../../evidence/s04/core-report-reference.json"
    ))
    .unwrap();
    let peer = Peer::start(|request| {
        if request.stage == 1
            && request.path.starts_with("/b?")
            && request.validator.as_deref() == Some(OLD)
        {
            FeedReply::body("||unrelated.example^\n", NEW)
        } else if request.validator.is_none() {
            FeedReply::body("||shared.lab.example.com^\n", OLD)
        } else {
            FeedReply::status("304 Not Modified")
        }
    });
    let mut configured = json!({
        "cache_directory":"feeds", "server_name":"fixture.example", "refresh_seconds": 1,
        "reporting":true,
        "feeds":[
            {"id":"a", "url":format!("http://{}/a?token=synthetic-secret", peer.address), "report_url":"http://a.fixture.example/core.txt"},
            {"id":"b", "url":format!("http://{}/b?token=synthetic-secret", peer.address), "report_url":"http://b.fixture.example/core.txt"}
        ]
    });
    std::fs::write(&config, serde_json::to_vec(&configured).unwrap()).unwrap();
    let (daemon, address) = Daemon::start(&config);
    assert_eq!(captured.reports.len(), 8);
    let probe = hex(&captured.reports[1].packet.query_hex);
    wait_for_reports(address, &probe, 2);
    for (index, case) in captured.reports.iter().enumerate() {
        if index == 4 {
            peer.stage.store(1, Ordering::Release);
            wait_for_reports(address, &probe, 1);
        }
        let query = hex(&case.packet.query_hex);
        for (reference, observed) in [
            (&case.packet.udp_hex, udp("127.0.0.1:0", address, &query)),
            (&case.packet.tcp_hex, tcp(address, &query)),
        ] {
            let reference = Message::from_vec(&hex(reference)).unwrap();
            assert_eq!(ede_report(&observed), ede_report(&reference));
            assert_eq!(observed, reference);
        }
    }
    daemon.stop();

    configured["feeds"][0]
        .as_object_mut()
        .unwrap()
        .remove("report_url");
    configured["feeds"][1]["report_url"] =
        json!(format!("http://b.fixture.example/{}", "x".repeat(915)));
    configured["refresh_seconds"] = json!(3600);
    std::fs::write(&config, serde_json::to_vec(&configured).unwrap()).unwrap();
    let (daemon, address) = Daemon::start(&config);
    let redacted = tcp(address, &probe);
    assert_eq!(ede_report(&redacted).len(), 1);
    let data = redacted.to_vec().unwrap();
    assert!(
        data.windows(b"feedId=a".len())
            .any(|window| window == b"feedId=a")
    );
    assert!(
        !data
            .windows(b"synthetic-secret".len())
            .any(|window| window == b"synthetic-secret")
    );
    daemon.stop();

    configured["feeds"][0]["report_url"] = configured["feeds"][1]["report_url"].clone();
    std::fs::write(&config, serde_json::to_vec(&configured).unwrap()).unwrap();
    let (daemon, address) = Daemon::start(&config);
    let mut query = Message::from_vec(&probe).unwrap();
    query.edns.as_mut().unwrap().set_max_payload(512);
    let packet = query.to_vec().unwrap();
    let limited = udp("127.0.0.1:0", address, &packet);
    assert!(limited.metadata.truncation);
    assert_eq!(limited.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(limited.authorities.len(), 1);
    assert!(ede_report(&limited).is_empty());
    assert_eq!(ede_report(&tcp(address, &packet)).len(), 1);
    daemon.stop();
}
