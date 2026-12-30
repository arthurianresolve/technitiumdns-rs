#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{
    Name, RData, Record, RecordType,
    rdata::{A, SOA},
};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");
static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(1);

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn query(id: u16, name: &str) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    message.to_vec().unwrap()
}

fn start(peer: SocketAddr, path: &std::path::Path) -> (Daemon, SocketAddr) {
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--upstream-udp",
            &peer.to_string(),
            "--forwarder-cache-persistence",
        ])
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);
    let output = daemon.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let line = BufReader::new(output)
            .lines()
            .map_while(Result::ok)
            .find_map(|line| line.strip_prefix("DNS listening on ").map(str::to_owned));
        let _ = sender.send(line);
    });
    let listener = receiver
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .expect("daemon did not publish DNS readiness")
        .parse()
        .unwrap();
    (daemon, listener)
}

fn start_native(resolver: &std::path::Path, path: &std::path::Path) -> (Daemon, SocketAddr) {
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--resolver-config",
        ])
        .arg(resolver)
        .args(["--forwarder-cache-persistence"])
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);
    let output = daemon.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let line = BufReader::new(output)
            .lines()
            .map_while(Result::ok)
            .find_map(|line| line.strip_prefix("DNS listening on ").map(str::to_owned));
        let _ = sender.send(line);
    });
    let listener = receiver
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .expect("daemon did not publish native DNS readiness")
        .parse()
        .unwrap();
    (daemon, listener)
}

fn request(listener: SocketAddr, id: u16, name: &str) -> Message {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket.send_to(&query(id, name), listener).unwrap();
    let mut bytes = [0; 4096];
    let (size, _) = socket.recv_from(&mut bytes).unwrap();
    Message::from_vec(&bytes[..size]).unwrap()
}

fn spawn_peer(answer_ip: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let address = peer.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let peer_count = Arc::clone(&count);
    let task = thread::spawn(move || {
        let mut bytes = [0; 4096];
        loop {
            let Ok((size, client)) = peer.recv_from(&mut bytes) else {
                return;
            };
            peer_count.fetch_add(1, Ordering::Relaxed);
            let request = Message::from_vec(&bytes[..size]).unwrap();
            let mut answer = Message::new(
                request.metadata.id,
                MessageType::Response,
                request.metadata.op_code,
            );
            answer.queries.clone_from(&request.queries);
            answer.metadata.recursion_available = true;
            if request.queries[0].name.to_string().starts_with("missing.") {
                answer.metadata.response_code = ResponseCode::NXDomain;
                answer.add_authority(Record::from_rdata(
                    Name::from_ascii("example.").unwrap(),
                    60,
                    RData::SOA(SOA::new(
                        Name::from_ascii("ns.example.").unwrap(),
                        Name::from_ascii("hostmaster.example.").unwrap(),
                        1,
                        60,
                        60,
                        600,
                        60,
                    )),
                ));
            } else {
                answer.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    60,
                    RData::A(A(answer_ip)),
                ));
            }
            peer.send_to(&answer.to_vec().unwrap(), client).unwrap();
        }
    });
    (address, count, task)
}

#[test]
fn daemon_publishes_cache_atomically_and_recovers_it_after_sigkill() {
    let directory = std::env::temp_dir().join(format!(
        "tdnsd-persist-{}-{}",
        std::process::id(),
        NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let snapshot = directory.join("answers.cache");
    let (peer_address, upstream_count, peer_thread) = spawn_peer(Ipv4Addr::new(192, 0, 2, 88));

    let (mut first, first_listener) = start(peer_address, &snapshot);
    let first_answer = request(first_listener, 8001, "daemon-persist.example.");
    assert_eq!(first_answer.metadata.id, 8001);
    let first_negative = request(first_listener, 8003, "missing.daemon-persist.example.");
    assert_eq!(
        first_negative.metadata.response_code,
        ResponseCode::NXDomain
    );
    assert_eq!(upstream_count.load(Ordering::Relaxed), 2);
    let deadline = Instant::now() + Duration::from_secs(4);
    while !snapshot.exists() {
        assert!(
            Instant::now() < deadline,
            "daemon did not publish a cache snapshot"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(std::fs::metadata(&snapshot).unwrap().len() > 44);
    assert_eq!(
        std::fs::metadata(&snapshot).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let published = std::fs::read(&snapshot).unwrap();
    thread::sleep(Duration::from_millis(1100));
    assert!(
        std::fs::read(&snapshot).unwrap() == published,
        "an idle timer tick rewrote the snapshot"
    );
    assert!(
        Command::new("kill")
            .args(["-KILL", &first.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let _ = first.0.wait();

    let (mut second, second_listener) = start(peer_address, &snapshot);
    let second_answer = request(second_listener, 8002, "daemon-persist.example.");
    assert_eq!(second_answer.metadata.id, 8002);
    assert!(second_answer.answers[0].ttl <= 59);
    let second_negative = request(second_listener, 8004, "missing.daemon-persist.example.");
    assert_eq!(second_negative.metadata.id, 8004);
    assert_eq!(
        second_negative.metadata.response_code,
        ResponseCode::NXDomain
    );
    assert!(second_negative.authorities[0].ttl <= 59);
    assert_eq!(upstream_count.load(Ordering::Relaxed), 2);
    assert!(
        Command::new("kill")
            .args(["-TERM", &second.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if second.0.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not stop after SIGTERM"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let (replacement_address, replacement_count, replacement_thread) =
        spawn_peer(Ipv4Addr::new(192, 0, 2, 89));
    let (mut third, third_listener) = start(replacement_address, &snapshot);
    let changed_answer = request(third_listener, 8005, "daemon-persist.example.");
    assert_eq!(changed_answer.metadata.id, 8005);
    assert!(matches!(
        changed_answer.answers[0].data,
        RData::A(A(address)) if address == Ipv4Addr::new(192, 0, 2, 89)
    ));
    assert_eq!(replacement_count.load(Ordering::Relaxed), 1);
    assert!(
        Command::new("kill")
            .args(["-TERM", &third.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if third.0.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "third daemon did not stop after SIGTERM"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let _ = peer_thread.join();
    let _ = replacement_thread.join();
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn native_daemon_persists_unsigned_cache_across_sigkill() {
    let directory = std::env::temp_dir().join(format!(
        "tdnsd-native-persist-{}-{}",
        std::process::id(),
        NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let resolver_config = directory.join("resolver.json");
    let snapshot = directory.join("native-answers.cache");
    let (peer_address, upstream_count, peer_thread) = spawn_peer(Ipv4Addr::new(192, 0, 2, 91));
    std::fs::write(
        &resolver_config,
        serde_json::json!({
            "views": [{"clients": "127.0.0.0/8", "default": {
                "mode": "udp", "address": peer_address, "validate": false
            }}]
        })
        .to_string(),
    )
    .unwrap();

    let (mut first, first_listener) = start_native(&resolver_config, &snapshot);
    let first_answer = request(first_listener, 9001, "native-persist.example.");
    assert_eq!(first_answer.metadata.id, 9001);
    assert_eq!(upstream_count.load(Ordering::Relaxed), 1);
    let deadline = Instant::now() + Duration::from_secs(4);
    while !snapshot.exists() {
        assert!(
            Instant::now() < deadline,
            "native daemon did not publish a cache snapshot"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let published = std::fs::read(&snapshot).unwrap();
    thread::sleep(Duration::from_millis(1100));
    assert!(
        std::fs::read(&snapshot).unwrap() == published,
        "an idle timer tick rewrote the snapshot"
    );
    assert!(
        Command::new("kill")
            .args(["-KILL", &first.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let _ = first.0.wait();

    let (mut second, second_listener) = start_native(&resolver_config, &snapshot);
    let restored_answer = request(second_listener, 9002, "native-persist.example.");
    assert_eq!(restored_answer.metadata.id, 9002);
    assert!(restored_answer.answers[0].ttl <= 59);
    assert!(restored_answer.answers[0].ttl >= 56);
    assert_eq!(
        upstream_count.load(Ordering::Relaxed),
        1,
        "restored native answer must not contact the peer"
    );
    assert!(
        Command::new("kill")
            .args(["-TERM", &second.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if second.0.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "native daemon did not stop after SIGTERM"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let _ = peer_thread.join();
    std::fs::remove_dir_all(directory).unwrap();
}
