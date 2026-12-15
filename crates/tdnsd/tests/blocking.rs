use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use serde::Deserialize;
use serde_json::{Value, json};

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
        let child = Command::new(env!("CARGO_BIN_EXE_tdnsd"))
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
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

fn configuration(path: &Path, peer: &Peer, feeds: &[&str], refresh: u32) {
    let feeds: Vec<_> = feeds
        .iter()
        .map(|feed| json!({"id":feed, "url": format!("http://{}/{feed}", peer.address)}))
        .collect();
    let config = json!({
        "cache_directory":"feeds",
        "server_name":"fixture.example",
        "clients":["127.0.0.1/32"],
        "refresh_seconds": refresh,
        "feeds":feeds
    });
    std::fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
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
    let mut client = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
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

fn observe(addr: SocketAddr, name: &str, expected: ResponseCode) {
    let request = query(name).to_vec().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let answer = udp("127.0.0.1:0", addr, &request);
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
    configuration(&config, &peer, &["wire", "exceptions"], 3600);
    let mut configured: Value = serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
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
            _ => FeedReply::status("304 Not Modified"),
        }
    });
    configuration(&config, &peer, &["a", "b"], 1);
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
    configuration(&config, &peer, &["a", "b"], 3600);
    let (second, restarted) = Daemon::start(&config);
    observe(restarted, "a-new.lab.example.com.", blocked);
    observe(restarted, "a-old.lab.example.com.", pass);
    observe(restarted, "child.b-old.lab.example.com.", blocked);
    observe(restarted, "shared.lab.example.com.", blocked);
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
