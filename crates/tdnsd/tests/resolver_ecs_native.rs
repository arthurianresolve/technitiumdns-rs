//! S05-ECS-001: zero-cap ECS behavior through the native resolver daemon route.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use serde_json::json;

const NAME: &str = "zero-cap.ecs.lab.example.";
static SCRATCH_ID: AtomicU64 = AtomicU64::new(0);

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

fn start(peer: SocketAddr) -> (Daemon, SocketAddr) {
    let id = SCRATCH_ID.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "tdnsd-native-ecs-zero-cap-{}-{id}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let config = json!({
        "views": [{
            "clients": "127.0.0.0/8",
            "default": {
                "mode": "udp",
                "address": peer.to_string(),
                "validate": false,
                "ecs": true
            }
        }],
        "limits": {"max_ecs_v4": 0, "max_ecs_v6": 56}
    });
    let path = directory.join("resolver.json");
    let stderr_path = directory.join("daemon.stderr");
    fs::write(&path, config.to_string()).unwrap();
    let mut process = Command::new(env!("CARGO_BIN_EXE_tdnsd"))
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
        ])
        .arg("--resolver-config")
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::from(fs::File::create(&stderr_path).unwrap()))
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
    let listener = match receiver.recv_timeout(Duration::from_secs(5)) {
        Ok(Some(address)) => address.parse().unwrap(),
        other => {
            let _ = process.kill();
            let _ = process.wait();
            let error = fs::read_to_string(stderr_path).unwrap_or_default();
            panic!("native resolver did not become ready ({other:?}): {error}");
        }
    };
    (Daemon { process, directory }, listener)
}

fn query(id: u16, address: Ipv4Addr) -> Message {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(NAME).unwrap(), RecordType::A));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(address),
            24,
            0,
        )));
    message.set_edns(edns);
    message
}

fn receive(socket: &UdpSocket) -> (Message, SocketAddr) {
    let mut buffer = [0; 4096];
    let (size, source) = socket.recv_from(&mut buffer).unwrap();
    (Message::from_vec(&buffer[..size]).unwrap(), source)
}

fn ecs(message: &Message) -> ClientSubnet {
    let options = message
        .edns
        .as_ref()
        .expect("ECS reply has no OPT record")
        .options()
        .get_all(EdnsCode::Subnet);
    let [EdnsOption::Subnet(subnet)] = options.as_slice() else {
        panic!("expected one ECS option");
    };
    *subnet
}

fn answer_zero_scope(peer: &UdpSocket, request: &Message, source: SocketAddr) {
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.queries.clone_from(&request.queries);
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        60,
        RData::A(A::new(192, 0, 2, 77)),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            0,
        )));
    response.set_edns(edns);
    peer.send_to(&response.to_vec().unwrap(), source).unwrap();
}

fn assert_client_reply(reply: &Message, id: u16, client_address: Ipv4Addr) {
    assert_eq!(reply.metadata.id, id);
    assert_eq!(reply.queries[0].name().to_ascii(), NAME);
    assert_eq!(reply.answers.len(), 1, "unexpected reply: {reply:?}");
    assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, 77)));
    let subnet = ecs(reply);
    assert_eq!(subnet.addr(), IpAddr::V4(client_address));
    assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
}

#[test]
fn s05_ecs_001_native_zero_source_cap_sends_zero_prefix_and_reuses_global_scope() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (daemon, listener) = start(peer.local_addr().unwrap());
    let first = UdpSocket::bind("127.0.0.31:0").unwrap();
    let second = UdpSocket::bind("127.0.0.32:0").unwrap();
    for client in [&first, &second] {
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }

    first
        .send_to(
            &query(50101, Ipv4Addr::new(198, 51, 100, 8))
                .to_vec()
                .unwrap(),
            listener,
        )
        .unwrap();
    let (upstream, upstream_source) = receive(&peer);
    assert_eq!(upstream.queries[0].name().to_ascii(), NAME);
    let upstream_ecs = ecs(&upstream);
    assert_eq!(upstream_ecs.addr(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(
        (upstream_ecs.source_prefix(), upstream_ecs.scope_prefix()),
        (0, 0)
    );
    answer_zero_scope(&peer, &upstream, upstream_source);

    let (cold, cold_source) = receive(&first);
    assert_eq!(cold_source, listener);
    assert_client_reply(&cold, 50101, Ipv4Addr::new(198, 51, 100, 0));

    second
        .send_to(
            &query(50102, Ipv4Addr::new(198, 51, 100, 25))
                .to_vec()
                .unwrap(),
            listener,
        )
        .unwrap();
    let (warm, warm_source) = receive(&second);
    assert_eq!(warm_source, listener);
    assert_client_reply(&warm, 50102, Ipv4Addr::new(198, 51, 100, 0));

    peer.set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let mut buffer = [0; 4096];
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            )
    ));
    drop(daemon);
}
