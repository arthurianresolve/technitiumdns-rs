//! S01-RESOURCE-DNSCRYPT-LIFECYCLE: daemon ownership through a held-reply rotation.
#![cfg(all(feature = "dnscrypt", target_os = "linux"))]

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, time::timeout};

const WINDOW: Duration = Duration::from_secs(5);
const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");
// A peer (two 32-byte keys and a u16 suite) plus a 12-byte nonce, in set and FIFO.
const NONCE_PAYLOAD_BYTES: u64 = 2 * (32 + 32 + 2 + 12);

struct Scratch(PathBuf);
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
fn signal(daemon: &Daemon, name: &str) {
    assert!(
        Command::new("kill")
            .args([name, &daemon.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
}
fn lines(stream: impl std::io::Read + Send + 'static) -> Receiver<String> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            if send.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    receive
}

fn report(output: &Receiver<String>, phase: &str) -> BTreeMap<String, usize> {
    let until = Instant::now() + WINDOW;
    let mut ownership = None;
    let mut budget = false;
    loop {
        let line = output
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .unwrap();
        if line.starts_with("dnscrypt_state_ownership ") {
            assert!(line.contains(" sampling=atomic_best_effort "), "{line}");
            let mut fields = BTreeMap::new();
            for token in line.split_ascii_whitespace().skip(1) {
                let (name, value) = token.split_once('=').unwrap();
                if name != "sampling" {
                    assert!(
                        fields
                            .insert(name.to_owned(), value.parse().unwrap())
                            .is_none()
                    );
                }
            }
            assert_eq!(fields.len(), 11, "{line}");
            assert_eq!(fields["version"], 2);
            assert_eq!(fields["shared_key_capacity"], 512);
            assert_eq!(fields["replay_nonce_capacity"], 8192);
            assert_eq!(fields["dnscrypt_socket_owners"], 0);
            assert!(ownership.replace(fields).is_none());
        }
        if line.starts_with("resource_budget ") {
            assert!(
                line.split_ascii_whitespace()
                    .any(|token| token == format!("phase={phase}"))
            );
            assert!(!budget);
            budget = true;
        }
        if line.starts_with("process_descriptors ") {
            assert!(budget);
            return ownership.expect("DNSCrypt ownership missing from resource frame");
        }
    }
}
fn snapshot(daemon: &Daemon, output: &Receiver<String>) -> BTreeMap<String, usize> {
    signal(daemon, "-USR1");
    report(output, "running")
}

/// Attribute only socket inodes held by this process, at the announced endpoint.
/// System-wide descriptor totals alone cannot identify DNSCrypt listeners.
fn listener_sockets(pid: u32, address: SocketAddr) -> BTreeMap<String, usize> {
    assert!(address.ip().is_loopback() && address.is_ipv4());
    let root = PathBuf::from(format!("/proc/{pid}"));
    let inodes: BTreeSet<_> = std::fs::read_dir(root.join("fd"))
        .unwrap()
        .filter_map(|entry| match std::fs::read_link(entry.unwrap().path()) {
            Ok(path) => Some(path.to_string_lossy().into_owned()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("process socket descriptor: {error}"),
        })
        .collect();
    let local = format!("0100007F:{:04X}", address.port());
    ["tcp", "udp"]
        .into_iter()
        .map(|protocol| {
            let table = std::fs::read_to_string(root.join("net").join(protocol)).unwrap();
            let count = table
                .lines()
                .skip(1)
                .filter(|line| {
                    let columns: Vec<_> = line.split_ascii_whitespace().collect();
                    columns[1] == local
                        && (protocol != "tcp" || columns[3] == "0A")
                        && inodes.contains(&format!("socket:[{}]", columns[9]))
                })
                .count();
            assert_eq!(count, 1, "{protocol} listener ownership at {address}");
            (protocol.to_owned(), count)
        })
        .collect()
}
fn sample(
    daemon: &Daemon,
    output: &Receiver<String>,
    address: SocketAddr,
    phase: &str,
) -> serde_json::Value {
    json!({"phase":phase,"dnscrypt":snapshot(daemon, output),"listener_sockets":listener_sockets(daemon.0.id(), address)})
}
fn query(id: u16) -> Message {
    let mut request = Message::new(id, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(
        Name::from_ascii(format!("held-{id}.resource.example.")).unwrap(),
        RecordType::A,
    ));
    request
}
async fn release(peer: &UdpSocket, request: &Message, from: SocketAddr) {
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.add_query(request.queries[0].clone());
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        0,
        RData::A(A::new(192, 0, 2, 46)),
    ));
    peer.send_to(&response.to_vec().unwrap(), from)
        .await
        .unwrap();
}
fn check_response(bytes: &[u8], expected: &Message) {
    let response = Message::from_vec(bytes).unwrap();
    assert_eq!(response.metadata.id, expected.metadata.id);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.queries, expected.queries);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].data, RData::A(A::new(192, 0, 2, 46)));
    assert_eq!(response.answers[0].ttl, 0);
}
fn sha(path: &Path) -> String {
    Sha256::digest(std::fs::read(path).unwrap())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s01_resource_dnscrypt_lifecycle_tracks_rotation_reply_and_listener_owners() {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("tdns-q046-dnscrypt-{}", std::process::id())));
    std::fs::create_dir(&scratch.0).unwrap();
    let bundle = scratch.0.join("bundle.bin");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    std::fs::write(
        &bundle,
        &*tdns_dnscrypt::issue(&[13; 32], 1, now - 10, now + 600).unwrap(),
    )
    .unwrap();
    let (tcp, udp) = tdns_transport::bind_dns("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let address = tcp.local_addr().unwrap();
    // Public verification key for the synthetic signing seed [13; 32].
    let provider = [
        145, 162, 138, 11, 116, 56, 21, 147, 164, 217, 70, 149, 121, 32, 137, 38, 175, 200, 173,
        130, 200, 131, 155, 118, 68, 53, 155, 158, 186, 154, 75, 58,
    ];
    let stamp = tdns_dnscrypt::Stamp::new(address, provider, "2.resource.example").unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    drop((tcp, udp));
    let mut daemon = Daemon(
        Command::new(DAEMON)
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dnscrypt-listen",
                &address.to_string(),
                "--dnscrypt-stamp",
                &stamp.encode(),
                "--dnscrypt-bundle",
            ])
            .arg(&bundle)
            .args([
                "--upstream-udp",
                &peer.local_addr().unwrap().to_string(),
                "--dns-request-timeout-ms",
                "30000",
                "--resource-report",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let ready = lines(daemon.0.stdout.take().unwrap());
    let output = lines(daemon.0.stderr.take().unwrap());
    assert!(
        ready
            .recv_timeout(WINDOW)
            .unwrap()
            .starts_with("admin listening on ")
    );
    assert_eq!(
        ready.recv_timeout(WINDOW).unwrap(),
        format!("DNSCrypt listening on {address}")
    );
    let initial = sample(&daemon, &output, address, "initial");
    let fields = &initial["dnscrypt"];
    assert_eq!(fields["certificate_entries"], 1);
    let certificate_bytes = fields["certificate_entry_payload_bytes"].as_u64().unwrap();
    assert!(certificate_bytes > 0);
    for key in [
        "active_replies",
        "shared_key_entries",
        "shared_key_payload_bytes",
        "replay_nonce_entries",
        "replay_nonce_payload_bytes",
    ] {
        assert_eq!(fields[key], 0, "{key}");
    }
    let mut samples = vec![initial];
    let mut receive = [0; 4096];
    for id in [1, 2] {
        let client =
            tdns_dnscrypt::Client::new(stamp.clone(), None, Duration::from_secs(30)).unwrap();
        let request = query(id);
        let expected = request.clone();
        let pending = tokio::spawn(async move { client.query(&request).await.unwrap() });
        let (size, from) = timeout(WINDOW, peer.recv_from(&mut receive))
            .await
            .unwrap()
            .unwrap();
        let upstream = Message::from_vec(&receive[..size]).unwrap();
        assert_eq!(upstream.queries, expected.queries);
        let held = sample(
            &daemon,
            &output,
            address,
            if id == 1 {
                "held_before_rotation"
            } else {
                "held_after_rotation"
            },
        );
        assert_eq!(held["dnscrypt"]["active_replies"], 1);
        assert_eq!(held["dnscrypt"]["certificate_entries"], 1);
        assert_eq!(
            held["dnscrypt"]["certificate_entry_payload_bytes"],
            certificate_bytes
        );
        assert_eq!(held["dnscrypt"]["shared_key_entries"], 1);
        assert_eq!(held["dnscrypt"]["replay_nonce_entries"], u64::from(id));
        let key_bytes = held["dnscrypt"]["shared_key_payload_bytes"]
            .as_u64()
            .unwrap();
        assert!(key_bytes > 0);
        assert_eq!(
            held["dnscrypt"]["replay_nonce_payload_bytes"],
            u64::from(id) * NONCE_PAYLOAD_BYTES
        );
        samples.push(held);
        if id == 1 {
            std::fs::write(
                &bundle,
                &*tdns_dnscrypt::issue(&[13; 32], 2, now - 10, now + 600).unwrap(),
            )
            .unwrap();
            signal(&daemon, "-USR2");
            let until = Instant::now() + WINDOW;
            loop {
                let line = output
                    .recv_timeout(until.saturating_duration_since(Instant::now()))
                    .unwrap();
                if line.starts_with("DNSCrypt bundle reloaded,") {
                    break;
                }
                assert!(!line.starts_with("DNSCrypt reload rejected"), "{line}");
            }
            let rotated = sample(&daemon, &output, address, "rotated_while_reply_held");
            assert_eq!(rotated["dnscrypt"]["active_replies"], 1);
            assert_eq!(rotated["dnscrypt"]["certificate_entries"], 2);
            assert_eq!(
                rotated["dnscrypt"]["certificate_entry_payload_bytes"],
                certificate_bytes * 2
            );
            assert_eq!(rotated["dnscrypt"]["shared_key_entries"], 0);
            let retained = rotated["dnscrypt"]["shared_key_payload_bytes"]
                .as_u64()
                .unwrap();
            assert!(retained > 0 && retained < key_bytes);
            assert_eq!(
                key_bytes - retained,
                2 * (32 + 32 + 2) + std::mem::size_of::<usize>() as u64
            );
            assert_eq!(rotated["dnscrypt"]["replay_nonce_entries"], 1);
            samples.push(rotated);
        }
        release(&peer, &upstream, from).await;
        check_response(&timeout(WINDOW, pending).await.unwrap().unwrap(), &expected);
        let finished = sample(
            &daemon,
            &output,
            address,
            if id == 1 {
                "old_reply_completed"
            } else {
                "new_reply_completed"
            },
        );
        assert_eq!(finished["dnscrypt"]["active_replies"], 0);
        assert_eq!(finished["dnscrypt"]["certificate_entries"], 1);
        assert_eq!(
            finished["dnscrypt"]["shared_key_entries"],
            u64::from(id - 1)
        );
        assert_eq!(finished["dnscrypt"]["replay_nonce_entries"], u64::from(id));
        if id == 1 {
            assert_eq!(finished["dnscrypt"]["shared_key_payload_bytes"], 0);
        }
        samples.push(finished);
    }
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut receive))
            .await
            .is_err(),
        "unexpected peer retry"
    );
    signal(&daemon, "-TERM");
    let shutdown = report(&output, "shutdown");
    for key in [
        "active_replies",
        "certificate_entries",
        "certificate_entry_payload_bytes",
        "shared_key_entries",
        "shared_key_payload_bytes",
        "replay_nonce_entries",
        "replay_nonce_payload_bytes",
        "dnscrypt_socket_owners",
    ] {
        assert_eq!(shutdown[key], 0, "{key}");
    }
    samples.push(json!({"phase":"shutdown","dnscrypt":shutdown}));
    let until = Instant::now() + WINDOW;
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < until, "daemon did not shut down");
        tokio::task::yield_now().await;
    }
    let _rebound = tdns_transport::bind_dns(address).await.unwrap();
    println!(
        "Q046_DNSCRYPT_OWNERSHIP {}",
        json!({
            "schema": 1,
            "case": "S01-RESOURCE-DNSCRYPT-LIFECYCLE",
            "daemon_pid": daemon.0.id(),
            "observer_pid": std::process::id(),
            "network_namespace": std::fs::read_link("/proc/self/ns/net").unwrap().to_string_lossy(),
            "pointer_bytes": std::mem::size_of::<usize>(),
            "daemon_sha256": sha(Path::new(DAEMON)),
            "observer_sha256": sha(&std::env::current_exe().unwrap()),
            "peer_requests": 2,
            "client_replies": 2,
            "listeners_rebound_after_shutdown": true,
            "samples": samples,
        })
    );
}
