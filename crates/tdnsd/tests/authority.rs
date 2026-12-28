//! S06. Exercise the daemon with a reachable, fully controlled UDP forwarder.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use serde_json::json;

const WAIT: Duration = Duration::from_secs(4);
const WWW: &str = "www.lab.example.com.";
const UPSTREAM: A = A::new(192, 0, 2, 99);
const LOCAL: A = A::new(192, 0, 2, 2);

struct Fixture {
    dir: PathBuf,
    peer: UdpSocket,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct Daemon {
    child: Child,
    addr: SocketAddr,
    events: mpsc::Receiver<String>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Fixture {
    fn new() -> Self {
        let peer = socket();
        let addr = peer.local_addr().unwrap();
        let dir = (0u32..)
            .find_map(|i| {
                let path =
                    std::env::temp_dir().join(format!("tdns-authority-{}-{i}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => Some(path),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => None,
                    Err(e) => panic!("create test directory: {e}"),
                }
            })
            .unwrap();
        let fixture = Self { dir, peer };
        fs::create_dir(fixture.dir.join("state")).unwrap();
        let resolver = json!({
            "views": [{"clients":"127.0.0.1/32", "default":{
                "mode":"udp", "address":addr.to_string(), "source":"127.0.0.1", "validate":false
            }}],
            "limits":{"workers":1,"queue":0,"waiters":2}
        });
        fs::write(fixture.dir.join("resolver.json"), resolver.to_string()).unwrap();
        fixture
    }

    fn candidate(&self, generation: u64, origin: &str, address: &str) {
        let ns = format!("ns.{origin}");
        let config = json!({"generation":generation, "zones":[{
            "origin":origin, "serial":generation, "primary":ns, "records":[
                {"name":ns,"type":"A","value":"192.0.2.1","ttl":60},
                {"name":format!("www.{origin}"),"type":"A","value":address,"ttl":60}
            ]
        }]});
        fs::write(self.dir.join("candidate.json"), config.to_string()).unwrap();
    }

    fn start(&self, load_candidate: bool) -> Daemon {
        self.start_control(load_candidate, false)
    }

    fn start_control(&self, load_candidate: bool, control: bool) -> Daemon {
        self.start_control_at("127.0.0.1:0", load_candidate, control)
    }

    fn start_control_at(&self, dns_listen: &str, load_candidate: bool, control: bool) -> Daemon {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tdnsd"));
        cmd.args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            dns_listen,
            "--resolver-config",
        ])
        .arg(self.dir.join("resolver.json"))
        .arg("--authority-state")
        .arg(self.dir.join("state"));
        if control {
            cmd.arg("--authority-control");
        }
        if load_candidate {
            cmd.arg("--authority-config")
                .arg(self.dir.join("candidate.json"));
        }
        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let err = child.stderr.take().unwrap();
        let (ready, rx) = mpsc::channel();
        let (tx, events) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                eprintln!("{line}");
                if line.starts_with("tdnsd: authority ") {
                    let _ = tx.send(line);
                }
            }
        });
        thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if let Some(addr) = line.strip_prefix("DNS listening on ") {
                    let _ = ready.send(addr.parse::<SocketAddr>().unwrap());
                    break;
                }
            }
        });
        let addr = rx.recv_timeout(WAIT).unwrap_or_else(|e| {
            let _ = child.kill();
            let _ = child.wait();
            panic!("DNS startup: {e}");
        });
        assert!(addr.ip().is_loopback() || addr.ip().is_unspecified());
        Daemon {
            child,
            addr,
            events,
        }
    }
}

#[test]
fn s06_publish_001_online_review_keeps_dns_serving_and_rejects_stale_approval() {
    use sha2::{Digest, Sha256};
    use std::os::unix::{fs::PermissionsExt, net::UnixStream};
    let fixture = Fixture::new();
    let state = fixture.dir.join("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fixture.candidate(1, "lab.example.com.", "192.0.2.2");
    let mut initial: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.dir.join("candidate.json")).unwrap()).unwrap();
    let mut scoped = initial["zones"].clone();
    scoped[0]["records"][1]["value"] = json!("192.0.2.8");
    initial["views"] = json!([{"name":"private","clients":["127.0.0.2/32"],"zones":scoped}]);
    fs::write(fixture.dir.join("candidate.json"), initial.to_string()).unwrap();
    let daemon = fixture.start_control(true, true);
    assert_eq!(
        fs::metadata(state.join("authority-control.sock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let check = |address| {
        let reply = receive(&daemon.send(73, WWW)).0;
        assert!(reply.metadata.authoritative);
        assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, address)));
    };
    check(2);
    let client = UdpSocket::bind("127.0.0.2:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client
        .send_to(&query(74, WWW).to_vec().unwrap(), daemon.addr)
        .unwrap();
    assert_eq!(
        receive(&client).0.answers[0].data,
        RData::A(A::new(192, 0, 2, 8))
    );
    // A partial operator frame cannot hold the DNS dispatcher or authority reader.
    let mut partial = UnixStream::connect(state.join("authority-control.sock")).unwrap();
    partial.write_all(&[0, 0]).unwrap();
    check(2);
    drop(partial);
    let command = |operation: &str, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tdnsd"))
            .args(["authority", operation, "--online", "--state"])
            .arg(&state)
            .arg("--manifest")
            .arg(fixture.dir.join("candidate.json"))
            .args(extra)
            .output()
            .unwrap()
    };
    initial["generation"] = json!(2);
    initial["zones"][0]["serial"] = json!(2);
    initial["zones"][0]["records"][1]["value"] = json!("192.0.2.3");
    let bytes = serde_json::to_vec(&initial).unwrap();
    fs::write(fixture.dir.join("candidate.json"), &bytes).unwrap();
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let preview = command("preview", &[]);
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let preview = String::from_utf8(preview.stdout).unwrap();
    assert!(preview.contains(&digest) && preview.contains("192.0.2.3"));
    check(2);
    assert!(
        !command("approve", &["--sha256", "wrong", "--base-generation", "1"])
            .status
            .success()
    );
    check(2);
    let approve = command("approve", &["--sha256", &digest, "--base-generation", "1"]);
    assert!(
        approve.status.success(),
        "{}",
        String::from_utf8_lossy(&approve.stderr)
    );
    check(3);
    assert!(
        !command("approve", &["--sha256", &digest, "--base-generation", "1"])
            .status
            .success()
    );
    check(3);
    drop(daemon);
    let daemon = fixture.start_control(false, true);
    assert_eq!(
        receive(&daemon.send(75, WWW)).0.answers[0].data,
        RData::A(A::new(192, 0, 2, 3))
    );
    drop(daemon);
}

impl Daemon {
    fn reload(&self, expected: &str) {
        assert!(
            Command::new("kill")
                .args(["-HUP", &self.child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let line = self.events.recv_timeout(WAIT).unwrap();
        assert!(
            line.starts_with(expected),
            "unexpected reload event: {line}"
        );
    }

    fn send(&self, id: u16, name: &str) -> UdpSocket {
        self.send_query(&query(id, name))
    }

    fn send_query(&self, msg: &Message) -> UdpSocket {
        let client = socket();
        client.connect(self.addr).unwrap();
        client.send(&msg.to_vec().unwrap()).unwrap();
        client
    }

    fn tcp(&self, id: u16, name: &str) -> Message {
        self.tcp_query(&query(id, name))
    }

    fn tcp_query(&self, msg: &Message) -> Message {
        let mut client = TcpStream::connect_timeout(&self.addr, WAIT).unwrap();
        client.set_read_timeout(Some(WAIT)).unwrap();
        let wire = msg.to_vec().unwrap();
        client
            .write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
            .unwrap();
        client.write_all(&wire).unwrap();
        let mut len = [0; 2];
        client.read_exact(&mut len).unwrap();
        let mut body = vec![0; usize::from(u16::from_be_bytes(len))];
        client.read_exact(&mut body).unwrap();
        Message::from_vec(&body).unwrap()
    }
}

#[cfg(target_os = "linux")]
#[test]
fn s06_local_001_authority_views_select_by_wildcard_udp_destination() {
    let fixture = Fixture::new();
    fixture.candidate(1, "lab.example.com.", "192.0.2.2");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.dir.join("candidate.json")).unwrap()).unwrap();
    let mut generic = manifest["zones"].clone();
    generic[0]["records"][1]["value"] = json!("192.0.2.4");
    let mut first = manifest["zones"].clone();
    first[0]["records"][1]["value"] = json!("192.0.2.8");
    let mut second = manifest["zones"].clone();
    second[0]["records"][1]["value"] = json!("192.0.2.9");
    manifest["views"] = json!([
        {
            "name":"all-local-destinations",
            "clients":["127.0.0.0/8"],
            "zones":generic
        },
        {
            "name":"first-destination",
            "clients":["127.0.0.0/8"],
            "destinations":["127.0.0.2/32"],
            "zones":first
        },
        {
            "name":"second-destination",
            "clients":["127.0.0.0/8"],
            "destinations":["127.0.0.3/32"],
            "zones":second
        }
    ]);
    fs::write(
        fixture.dir.join("candidate.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let daemon = fixture.start_control_at("0.0.0.0:0", true, false);
    let client = socket();
    for (id, destination, expected) in [
        (81, "127.0.0.2", 8),
        (82, "127.0.0.3", 9),
        (83, "127.0.0.4", 4),
        (84, "127.0.0.5", 4),
    ] {
        let destination = SocketAddr::new(destination.parse().unwrap(), daemon.addr.port());
        client
            .send_to(&query(id, WWW).to_vec().unwrap(), destination)
            .unwrap();
        let (reply, source) = receive(&client);
        assert_eq!(source, destination);
        assert_eq!(reply.metadata.id, id);
        assert!(reply.metadata.authoritative);
        assert_eq!(
            reply.answers[0].data,
            RData::A(A::new(192, 0, 2, expected)),
            "id={id} destination={destination} answer={:?}",
            reply.answers[0].data
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn s06_local_001_destination_precedence_then_client_prefix_is_applied_by_daemon() {
    for reverse in [false, true] {
        let fixture = Fixture::new();
        fixture.candidate(1, "lab.example.com.", "192.0.2.2");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.dir.join("candidate.json")).unwrap()).unwrap();
        manifest["zones"][0]["records"][1]["value"] = json!("192.0.2.4");
        let default_zones = manifest["zones"].clone();
        let zone_for = |address: &str| {
            let mut zones = default_zones.clone();
            zones[0]["records"][1]["value"] = json!(address);
            zones
        };
        let mut views = json!([
            {
                "name":"destination-wide-client-narrow",
                "clients":["127.0.0.1/32"],
                "destinations":["127.0.0.0/8"],
                "zones":zone_for("192.0.2.11")
            },
            {
                "name":"destination-narrow-client-wide",
                "clients":["127.0.0.0/8"],
                "destinations":["127.0.0.2/32"],
                "zones":zone_for("192.0.2.12")
            },
            {
                "name":"destination-narrow-client-narrow",
                "clients":["127.0.0.3/32"],
                "destinations":["127.0.0.2/32"],
                "zones":zone_for("192.0.2.13")
            },
            {
                "name":"matched-empty",
                "clients":["127.0.0.0/8"],
                "destinations":["127.0.0.5/32"],
                "zones":[]
            }
        ]);
        if reverse {
            views.as_array_mut().unwrap().reverse();
        }
        manifest["views"] = views;
        fs::write(
            fixture.dir.join("candidate.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        let daemon = fixture.start_control_at("0.0.0.0:0", true, false);
        for (id, client_ip, destination_ip, last_octet) in [
            (91, "127.0.0.1", "127.0.0.2", 12), // Destination /32 beats client /32.
            (92, "127.0.0.3", "127.0.0.2", 13), // Client /32 wins at equal destination prefix.
            (93, "127.0.0.1", "127.0.0.4", 11), // Client /32 wins within destination /8.
            (94, "127.0.0.4", "127.0.0.4", 4),  // Unmatched destination uses default.
        ] {
            let client = UdpSocket::bind(format!("{client_ip}:0")).unwrap();
            client.set_read_timeout(Some(WAIT)).unwrap();
            let destination = SocketAddr::new(destination_ip.parse().unwrap(), daemon.addr.port());
            client
                .send_to(&query(id, WWW).to_vec().unwrap(), destination)
                .unwrap();
            let (reply, source) = receive(&client);
            assert_eq!(source, destination);
            assert_eq!(reply.metadata.id, id);
            assert!(reply.metadata.authoritative);
            assert_eq!(
                reply.answers[0].data,
                RData::A(A::new(192, 0, 2, last_octet)),
                "reverse={reverse} id={id} client={client_ip} destination={destination}"
            );
        }

        let denied = UdpSocket::bind("127.0.0.1:0").unwrap();
        denied.set_read_timeout(Some(WAIT)).unwrap();
        let destination = SocketAddr::new("127.0.0.5".parse().unwrap(), daemon.addr.port());
        let mut request = query(95, WWW);
        request.metadata.recursion_desired = false;
        denied
            .send_to(&request.to_vec().unwrap(), destination)
            .unwrap();
        let (reply, source) = receive(&denied);
        assert_eq!(source, destination);
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        assert!(!reply.metadata.authoritative);
        assert!(
            reply.answers.is_empty(),
            "matched empty view fell back to default"
        );

        // A matched empty view may recurse when permitted, but it must not
        // expose the default authoritative answer or lose its cache isolation.
        let recursive = UdpSocket::bind("127.0.0.1:0").unwrap();
        recursive.set_read_timeout(Some(WAIT)).unwrap();
        let destination = SocketAddr::new("127.0.0.5".parse().unwrap(), daemon.addr.port());
        recursive
            .send_to(&query(98, WWW).to_vec().unwrap(), destination)
            .unwrap();
        let mut upstream_wire = [0; 4096];
        let (upstream_len, upstream_client) = fixture.peer.recv_from(&mut upstream_wire).unwrap();
        let upstream_query = Message::from_vec(&upstream_wire[..upstream_len]).unwrap();
        assert_eq!(
            upstream_query.queries[0].name,
            Name::from_ascii(WWW).unwrap()
        );
        let mut upstream_reply = Message::new(
            upstream_query.metadata.id,
            MessageType::Response,
            upstream_query.metadata.op_code,
        );
        upstream_reply.queries.clone_from(&upstream_query.queries);
        upstream_reply.metadata.recursion_available = true;
        upstream_reply.add_answer(Record::from_rdata(
            Name::from_ascii(WWW).unwrap(),
            60,
            RData::A(UPSTREAM),
        ));
        fixture
            .peer
            .send_to(&upstream_reply.to_vec().unwrap(), upstream_client)
            .unwrap();
        let (reply, source) = receive(&recursive);
        assert_eq!(source, destination);
        assert_eq!(reply.metadata.id, 98);
        assert!(!reply.metadata.authoritative);
        assert_eq!(reply.answers[0].data, RData::A(UPSTREAM));

        recursive
            .send_to(&query(99, WWW).to_vec().unwrap(), destination)
            .unwrap();
        let (reply, source) = receive(&recursive);
        assert_eq!(source, destination);
        assert_eq!(reply.metadata.id, 99);
        assert!(!reply.metadata.authoritative);
        assert_eq!(reply.answers[0].data, RData::A(UPSTREAM));
        fixture
            .peer
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut unexpected = [0; 4096];
        assert!(matches!(
            fixture.peer.recv_from(&mut unexpected),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock
                )
        ));

        let destination = SocketAddr::new("127.0.0.2".parse().unwrap(), daemon.addr.port());
        let mut client = TcpStream::connect_timeout(&destination, WAIT).unwrap();
        client.set_read_timeout(Some(WAIT)).unwrap();
        let request = query(96, WWW).to_vec().unwrap();
        client
            .write_all(&u16::try_from(request.len()).unwrap().to_be_bytes())
            .unwrap();
        client.write_all(&request).unwrap();
        let mut length = [0; 2];
        client.read_exact(&mut length).unwrap();
        let mut wire = vec![0; usize::from(u16::from_be_bytes(length))];
        client.read_exact(&mut wire).unwrap();
        let reply = Message::from_vec(&wire).unwrap();
        assert_eq!(reply.metadata.id, 96);
        assert!(reply.metadata.authoritative);
        assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, 12)));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn s06_local_001_authority_views_select_by_ipv6_wildcard_destination() {
    let fixture = Fixture::new();
    fixture.candidate(1, "lab.example.com.", "192.0.2.2");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.dir.join("candidate.json")).unwrap()).unwrap();
    let mut zones = manifest["zones"].clone();
    zones[0]["records"][1]["value"] = json!("192.0.2.21");
    manifest["views"] = json!([{
        "name":"ipv6-loopback-destination",
        "clients":["::/0"],
        "destinations":["::1/128"],
        "zones":zones
    }]);
    fs::write(
        fixture.dir.join("candidate.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    let daemon = fixture.start_control_at("[::]:0", true, false);
    let client = UdpSocket::bind("[::1]:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let destination = SocketAddr::new("::1".parse().unwrap(), daemon.addr.port());
    client
        .send_to(&query(97, WWW).to_vec().unwrap(), destination)
        .unwrap();
    let (reply, source) = receive(&client);
    assert_eq!(source, destination);
    assert_eq!(reply.metadata.id, 97);
    assert!(reply.metadata.authoritative);
    assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, 21)));
}

fn socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
}

fn query(id: u16, name: &str) -> Message {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    msg.edns = Some(Edns::new());
    msg
}

fn receive(socket: &UdpSocket) -> (Message, SocketAddr) {
    let mut buf = [0; 4096];
    let (len, from) = socket.recv_from(&mut buf).unwrap();
    (Message::from_vec(&buf[..len]).unwrap(), from)
}

fn hold(peer: &UdpSocket, name: &str) -> (Message, SocketAddr) {
    let (request, source) = receive(peer);
    assert!(source.ip().is_loopback());
    assert_eq!(request.metadata.message_type, MessageType::Query);
    assert!(request.metadata.recursion_desired);
    assert_eq!(request.queries, query(0, name).queries);
    (request, source)
}

fn release(peer: &UdpSocket, request: (Message, SocketAddr)) {
    release_with_ttl(peer, request, 60)
}

fn release_with_ttl(peer: &UdpSocket, (mut msg, source): (Message, SocketAddr), ttl: u32) {
    msg.metadata.message_type = MessageType::Response;
    msg.metadata.recursion_available = true;
    msg.add_answer(Record::from_rdata(
        msg.queries[0].name.clone(),
        ttl,
        RData::A(UPSTREAM),
    ));
    peer.send_to(&msg.to_vec().unwrap(), source).unwrap();
}

fn quiet(socket: &UdpSocket) {
    socket
        .set_read_timeout(Some(Duration::from_millis(75)))
        .unwrap();
    let err = socket.recv_from(&mut [0; 4096]).unwrap_err();
    assert!(
        matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock),
        "{err}"
    );
    socket.set_read_timeout(Some(WAIT)).unwrap();
}

fn check(msg: Message, id: u16, name: &str, aa: bool, address: A) {
    assert_eq!(msg.metadata.id, id);
    assert_eq!(msg.metadata.message_type, MessageType::Response);
    assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
    assert!(msg.metadata.recursion_desired && msg.metadata.recursion_available);
    assert!(!msg.metadata.truncation);
    assert_eq!(msg.metadata.authoritative, aa);
    assert_eq!(msg.queries, query(id, name).queries);
    assert_eq!(msg.answers.len(), 1);
    let answer = &msg.answers[0];
    assert_eq!(answer.name, msg.queries[0].name);
    assert_eq!(answer.data, RData::A(address));
    if aa {
        assert_eq!(answer.ttl, 60);
    }
}

#[test]
fn q011_local_answer_overrides_warm_recursion_and_survives_saturation() {
    let f = Fixture::new();
    f.candidate(1, "other.example.com.", "192.0.2.3");
    let server = f.start(true);
    let cold = server.send(1, WWW);
    release(&f.peer, hold(&f.peer, WWW));
    check(receive(&cold).0, 1, WWW, false, UPSTREAM);
    check(receive(&server.send(2, WWW)).0, 2, WWW, false, UPSTREAM);
    quiet(&f.peer);

    f.candidate(2, "lab.example.com.", "192.0.2.2");
    server.reload("tdnsd: authority published 2");
    check(receive(&server.send(3, WWW)).0, 3, WWW, true, LOCAL);
    quiet(&f.peer);
    drop(server);

    // Empty resolver cache, same wire query as the original cold miss.
    let server = f.start(false);
    check(receive(&server.send(1, WWW)).0, 1, WWW, true, LOCAL);
    quiet(&f.peer);

    // Occupy the sole worker and observe an unrelated miss dropped. A different
    // local owner must still be served before the held upstream is released.
    let busy = "active.example.com.";
    let other = "independent.example.com.";
    let leader = server.send(4, busy);
    let held = hold(&f.peer, busy);
    let dropped = server.send(5, other);
    quiet(&dropped);
    let ns = "ns.lab.example.com.";
    check(server.tcp(6, ns), 6, ns, true, A::new(192, 0, 2, 1));
    quiet(&f.peer);
    quiet(&leader);
    release(&f.peer, held);
    check(receive(&leader).0, 4, busy, false, UPSTREAM);
    let retry = server.send(7, other);
    release(&f.peer, hold(&f.peer, other));
    check(receive(&retry).0, 7, other, false, UPSTREAM);
    quiet(&dropped);
    quiet(&f.peer);
}

#[test]
fn q034_rejected_candidate_preserves_live_and_persisted_generation() {
    let f = Fixture::new();
    f.candidate(1, "lab.example.com.", "192.0.2.1");
    let server = f.start(true);
    check(server.tcp(10, WWW), 10, WWW, true, A::new(192, 0, 2, 1));
    f.candidate(2, "lab.example.com.", "192.0.2.2");
    server.reload("tdnsd: authority published 2");
    check(receive(&server.send(11, WWW)).0, 11, WWW, true, LOCAL);
    f.candidate(3, "lab.example.com.", "invalid-address");
    server.reload("tdnsd: authority reload failed:");
    check(server.tcp(12, WWW), 12, WWW, true, LOCAL);
    drop(server);

    let recovered = f.start(false);
    check(receive(&recovered.send(13, WWW)).0, 13, WWW, true, LOCAL);
    quiet(&f.peer);
}

#[test]
fn q038_ordinary_listener_cannot_change_published_data() {
    // The S06 primary is read-only on the wire. This is a boundary check,
    // not evidence of S07 authenticated update support.
    let f = Fixture::new();
    f.candidate(1, "lab.example.com.", "192.0.2.2");
    let server = f.start(true);
    let path = f.dir.join("state/authority.json");
    let before = fs::read(&path).unwrap();
    let mut update = Message::new(21, MessageType::Query, OpCode::Update);
    update.add_query(Query::query(
        Name::from_ascii("lab.example.com.").unwrap(),
        RecordType::SOA,
    ));
    update.authorities.push(Record::from_rdata(
        Name::from_ascii(WWW).unwrap(),
        5,
        RData::A(UPSTREAM),
    ));
    let client = socket();
    client.connect(server.addr).unwrap();
    client.send(&update.to_vec().unwrap()).unwrap();
    let result = receive(&client).0;
    assert_eq!(result.metadata.id, 21);
    assert_eq!(result.metadata.response_code, ResponseCode::NotImp);
    assert!(result.answers.is_empty());
    check(server.tcp(22, WWW), 22, WWW, true, LOCAL);
    drop(server);
    assert_eq!(fs::read(path).unwrap(), before);
    let recovered = f.start(false);
    check(recovered.tcp(23, WWW), 23, WWW, true, LOCAL);
    quiet(&f.peer);
}

#[test]
fn startup_requires_listener_valid_state_and_separate_input() {
    let f = Fixture::new();
    f.candidate(1, "lab.example.com.", "192.0.2.2");
    let state = f.dir.join("state");
    let candidate = f.dir.join("candidate.json");
    let inside = state.join("candidate.json");
    fs::copy(&candidate, &inside).unwrap();
    let reject = |listening: bool, source: Option<&std::path::Path>, reason: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tdnsd"));
        cmd.args(["--admin-listen", "127.0.0.1:0"])
            .arg("--authority-state")
            .arg(&state);
        if listening {
            cmd.args(["--dns-listen", "127.0.0.1:0"]);
        }
        if let Some(path) = source {
            cmd.arg("--authority-config").arg(path);
        }
        let mut child = cmd
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let start = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() >= WAIT {
                let _ = child.kill();
                let _ = child.wait();
                panic!("unexpected startup success");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains(reason), "{err}");
    };
    reject(false, Some(&candidate), "requires a DNS listener");
    reject(true, None, "no committed generation");
    reject(true, Some(&inside), "outside the state directory");
    assert!(!state.join("authority.json").exists());
}

#[path = "authority/admission.rs"]
mod admission;
#[path = "authority/child.rs"]
mod child;
#[path = "authority/delegation.rs"]
mod delegation;
#[path = "authority/forwarder_zone.rs"]
mod forwarder_zone;
#[path = "authority/publication.rs"]
mod publication;

#[test]
fn s05_cache_maintenance_001_pressure_retains_live_answer_beside_local_authority() {
    let fixture = Fixture::new();
    let path = fixture.dir.join("resolver.json");
    let mut config: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config["limits"]["entries"] = json!(2);
    fs::write(path, config.to_string()).unwrap();
    fixture.candidate(1, "lab.example.com.", "192.0.2.2");
    let server = fixture.start(true);
    let live = "live.pressure.example.";
    for (id, name, ttl) in [
        (1, live, 60),
        (2, "short.pressure.example.", 1),
        (3, "new.pressure.example.", 60),
    ] {
        if id == 3 {
            thread::sleep(Duration::from_millis(1150));
        }
        let client = server.send(id, name);
        release_with_ttl(&fixture.peer, hold(&fixture.peer, name), ttl);
        let reply = receive(&client).0;
        assert_eq!(reply.answers[0].ttl, ttl);
        check(reply, id, name, false, UPSTREAM);
    }
    check(receive(&server.send(4, WWW)).0, 4, WWW, true, LOCAL);
    quiet(&fixture.peer);
    let client = server.send(5, live);
    quiet(&fixture.peer);
    check(receive(&client).0, 5, live, false, UPSTREAM);
}
