use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ipnet::IpNet;
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use tdns_transport::{
    IngressLimits, QuicListener, QuicProtocol, TlsIdentity, serve_doh2, serve_dot,
};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");
static SCRATCH_ID: AtomicU64 = AtomicU64::new(0);

fn ede_details(reply: &Message) -> Vec<(u16, String)> {
    reply
        .edns
        .iter()
        .flat_map(|edns| edns.options().get_all(EdnsCode::Unknown(15)))
        .map(|option| match option {
            EdnsOption::Unknown(15, data) if data.len() >= 2 => (
                u16::from_be_bytes([data[0], data[1]]),
                String::from_utf8(data[2..].to_vec()).unwrap(),
            ),
            _ => panic!("unexpected EDE option"),
        })
        .collect()
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        loop {
            let id = SCRATCH_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("tdnsd-routes-{}-{id}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("route scratch: {error}"),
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

fn start(config: &Path, default_udp: Option<SocketAddr>) -> (Daemon, SocketAddr) {
    start_with_ca(config, default_udp, None)
}

fn start_with_ca(
    config: &Path,
    default_udp: Option<SocketAddr>,
    ca: Option<&Path>,
) -> (Daemon, SocketAddr) {
    start_with_options(config, default_udp, ca, &[])
}

fn start_with_options(
    config: &Path,
    default_udp: Option<SocketAddr>,
    ca: Option<&Path>,
    extra: &[&str],
) -> (Daemon, SocketAddr) {
    let mut command = Command::new(DAEMON);
    command.args([
        "--admin-listen",
        "127.0.0.1:0",
        "--dns-listen",
        "127.0.0.1:0",
    ]);
    if let Some(peer) = default_udp {
        command.arg("--upstream-udp").arg(peer.to_string());
    }
    if let Some(ca) = ca {
        command.arg("--forwarding-ca").arg(ca);
    }
    command.args(extra);
    let child = command
        .arg("--forwarding-config")
        .arg(config)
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
    (daemon, listener)
}

fn start_default_udp(peer: SocketAddr, extra: &[&str]) -> (Daemon, SocketAddr) {
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--upstream-udp",
        ])
        .arg(peer.to_string())
        .args(extra)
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
    (daemon, listener)
}

fn forwarding_view_trial(reverse: bool, answers: [&str; 2], peer_ecs_scopes: Option<[u8; 2]>) {
    let scratch = Scratch::new();
    let config = scratch.0.join("forwarding.json");
    let left_peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let right_peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    for peer in [&left_peer, &right_peer] {
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    }
    let document = serde_json::json!({
        "networkGroupMap": {
            "127.0.0.2/32": "left",
            "127.0.0.3/32": "right"
        },
        "forwarders": [
            {"name":"left-peer", "forwarderProtocol":"Udp", "forwarderAddresses":[left_peer.local_addr().unwrap().to_string()], "dnssecValidation":false},
            {"name":"right-peer", "forwarderProtocol":"Udp", "forwarderAddresses":[right_peer.local_addr().unwrap().to_string()], "dnssecValidation":false}
        ],
        "groups": [
            {"name":"left", "forwardings":[{"domains":["view-route.example"], "forwarders":["left-peer"]}]},
            {"name":"right", "forwardings":[{"domains":["view-route.example"], "forwarders":["right-peer"]}]}
        ]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start(&config, None);

    let left_client = UdpSocket::bind("127.0.0.2:0").unwrap();
    let right_client = UdpSocket::bind("127.0.0.3:0").unwrap();
    for client in [&left_client, &right_client] {
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    let mut query = Message::new(51000, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("view-route.example.").unwrap(),
        RecordType::A,
    ));
    let order = if reverse {
        [(&right_client, 51001), (&left_client, 51000)]
    } else {
        [(&left_client, 51000), (&right_client, 51001)]
    };
    for (client, id) in order {
        query.metadata.id = id;
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    }

    let mut buffer = [0; 4096];
    let (left_size, left_source) = left_peer.recv_from(&mut buffer).unwrap();
    let left_upstream = Message::from_vec(&buffer[..left_size]).unwrap();
    assert_eq!(left_upstream.metadata.id, 51000);
    let (right_size, right_source) = right_peer.recv_from(&mut buffer).unwrap();
    let right_upstream = Message::from_vec(&buffer[..right_size]).unwrap();
    assert_eq!(right_upstream.metadata.id, 51001);
    assert_eq!(left_upstream.queries, right_upstream.queries);

    for (peer, source, upstream, address) in [
        (&left_peer, left_source, &left_upstream, answers[0]),
        (&right_peer, right_source, &right_upstream, answers[1]),
    ] {
        let mut answer = Message::new(
            upstream.metadata.id,
            MessageType::Response,
            upstream.metadata.op_code,
        );
        answer.queries.clone_from(&upstream.queries);
        answer.add_answer(Record::from_rdata(
            upstream.queries[0].name.clone(),
            60,
            RData::A(A(address.parse().unwrap())),
        ));
        peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    }
    for (client, id, address) in [
        (&left_client, 51000, answers[0]),
        (&right_client, 51001, answers[1]),
    ] {
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(response.metadata.id, id);
        assert_eq!(
            response.answers[0].data,
            RData::A(A(address.parse().unwrap()))
        );
    }

    for (client, id, address) in [
        (&left_client, 51002, answers[0]),
        (&right_client, 51003, answers[1]),
    ] {
        query.metadata.id = id;
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let warm = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(warm.metadata.id, id);
        assert_eq!(warm.answers[0].data, RData::A(A(address.parse().unwrap())));
    }
    let unmatched_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    unmatched_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    query.metadata.id = 51004;
    unmatched_client
        .send_to(&query.to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = unmatched_client.recv_from(&mut buffer).unwrap();
    let unmatched = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(unmatched.metadata.id, 51004);
    assert_eq!(unmatched.metadata.response_code, ResponseCode::ServFail);
    assert!(unmatched.answers.is_empty());
    if let Some(peer_ecs_scopes) = peer_ecs_scopes {
        let client_subnet: IpAddr = "198.51.100.0".parse().unwrap();
        let mut ecs_query = Message::new(53000, MessageType::Query, OpCode::Query);
        ecs_query.metadata.recursion_desired = true;
        ecs_query.add_query(Query::query(
            Name::from_ascii("ecs.view-route.example.").unwrap(),
            RecordType::A,
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(client_subnet, 25, 0)));
        ecs_query.edns = Some(edns);
        let clients = [&left_client, &right_client];
        let peers = [&left_peer, &right_peer];
        let ecs_order = if reverse { [1, 0] } else { [0, 1] };
        for view in ecs_order {
            let client = clients[view];
            let id = 53000 + view as u16;
            ecs_query.metadata.id = id;
            client
                .send_to(&ecs_query.to_vec().unwrap(), listener)
                .unwrap();
        }
        for view in ecs_order {
            let peer = peers[view];
            let id = 53000 + view as u16;
            let address = answers[view];
            let scope = peer_ecs_scopes[view];
            let (size, source) = peer.recv_from(&mut buffer).unwrap();
            let upstream = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(upstream.metadata.id, id);
            let Some(EdnsOption::Subnet(subnet)) = upstream
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Subnet)
            else {
                panic!("missing public ECS at selected peer")
            };
            assert_eq!(subnet.addr(), client_subnet);
            assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
            let mut answer = Message::new(
                upstream.metadata.id,
                MessageType::Response,
                upstream.metadata.op_code,
            );
            answer.queries.clone_from(&upstream.queries);
            answer.add_answer(Record::from_rdata(
                upstream.queries[0].name.clone(),
                60,
                RData::A(A(address.parse().unwrap())),
            ));
            if scope != 0 {
                let mut edns = Edns::new();
                edns.set_max_payload(1232);
                edns.options_mut()
                    .insert(EdnsOption::Subnet(ClientSubnet::new(
                        client_subnet,
                        24,
                        scope,
                    )));
                answer.set_edns(edns);
            }
            peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
        }
        for (client, id, address, scope) in [
            (&left_client, 53000, answers[0], peer_ecs_scopes[0]),
            (&right_client, 53001, answers[1], peer_ecs_scopes[1]),
            (&left_client, 53002, answers[0], peer_ecs_scopes[0]),
            (&right_client, 53003, answers[1], peer_ecs_scopes[1]),
        ] {
            if id >= 53002 {
                ecs_query.metadata.id = id;
                client
                    .send_to(&ecs_query.to_vec().unwrap(), listener)
                    .unwrap();
            }
            let (size, _) = client.recv_from(&mut buffer).unwrap();
            let response = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(response.metadata.id, id);
            assert_eq!(
                response.answers[0].data,
                RData::A(A(address.parse().unwrap()))
            );
            let Some(EdnsOption::Subnet(subnet)) = response
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Subnet)
            else {
                panic!("missing public ECS on client reply")
            };
            assert_eq!(subnet.addr(), client_subnet);
            assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (25, scope));
        }
    }
    for peer in [&left_peer, &right_peer] {
        peer.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(matches!(
            peer.recv_from(&mut buffer),
            Err(error)
                if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));
    }
    stop(&mut daemon);
}

#[test]
fn s05_view_001_forwarding_config_sends_overlapping_views_to_distinct_peers() {
    forwarding_view_trial(false, ["192.0.2.1", "192.0.2.1"], None);
}

#[test]
fn s05_view_002_forwarding_config_keeps_different_answers_in_both_arrival_orders() {
    for reverse in [false, true] {
        forwarding_view_trial(reverse, ["192.0.2.1", "192.0.2.2"], None);
    }
}

#[test]
fn s05_ecs_001_private_route_views_keep_public_scope_zero_without_upstream_ecs() {
    forwarding_view_trial(false, ["192.0.2.1", "192.0.2.2"], Some([0, 0]));
}

#[test]
fn s05_ecs_001_private_route_views_keep_distinct_peer_scopes() {
    for reverse in [false, true] {
        forwarding_view_trial(reverse, ["192.0.2.41", "192.0.2.42"], Some([24, 16]));
    }
}

#[test]
fn s05_ecs_001_matched_private_views_preserve_public_scope_zero() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-joint-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-joint-reference.json"
    ))
    .unwrap();
    assert_eq!(reference["trials"].as_array().unwrap().len(), 2);
    for (trial, original) in inputs["trials"]
        .as_array()
        .unwrap()
        .iter()
        .zip(reference["trials"].as_array().unwrap())
    {
        assert_eq!(trial["id"], original["trial"]);
        let scratch = Scratch::new();
        let config = scratch.0.join("ecs-joint-forwarding.json");
        let peers = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        ];
        for peer in &peers {
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
        let clients = [
            UdpSocket::bind("127.0.0.31:0").unwrap(),
            UdpSocket::bind("127.0.0.32:0").unwrap(),
        ];
        for client in &clients {
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        let name = inputs["name"].as_str().unwrap();
        let document = serde_json::json!({
            "networkGroupMap": {"127.0.0.31/32":"first","127.0.0.32/32":"second"},
            "forwarders": [
                {"name":"peer0","forwarderProtocol":"Udp","forwarderAddresses":[peers[0].local_addr().unwrap().to_string()],"dnssecValidation":false},
                {"name":"peer1","forwarderProtocol":"Udp","forwarderAddresses":[peers[1].local_addr().unwrap().to_string()],"dnssecValidation":false}
            ],
            "groups": [
                {"name":"first","forwardings":[{"domains":[name],"forwarders":["peer0"]}]},
                {"name":"second","forwardings":[{"domains":[name],"forwarders":["peer1"]}]}
            ]
        });
        std::fs::write(&config, document.to_string()).unwrap();
        let (mut daemon, listener) =
            start_with_options(&config, None, None, &["--ecs-max-v4", "24"]);
        let dns_name = Name::from_ascii(format!("{name}.")).unwrap();
        let queries = (0..2)
            .map(|view| {
                let query = |phase: &str| {
                    original[phase]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|row| row["view"].as_u64() == Some(view))
                        .unwrap()["query_hex"]
                        .as_str()
                        .unwrap()
                };
                let cold = query("cold");
                assert_eq!(cold, query("warm"));
                (0..cold.len())
                    .step_by(2)
                    .map(|offset| u8::from_str_radix(&cold[offset..offset + 2], 16).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let order: Vec<usize> = trial["order"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_u64().unwrap() as usize)
            .collect();
        assert_eq!(
            order,
            original["order"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_u64().unwrap() as usize)
                .collect::<Vec<_>>()
        );
        assert_eq!(original["cache_by_view"], inputs["answers"]);
        let mut buffer = [0; 4096];
        for (phase, expected) in [("cold", &original["cold"]), ("warm", &original["warm"])] {
            for (position, &view) in order.iter().enumerate() {
                clients[view].send_to(&queries[view], listener).unwrap();
                if phase == "cold" {
                    let (size, origin) = peers[view].recv_from(&mut buffer).unwrap();
                    let upstream = Message::from_vec(&buffer[..size]).unwrap();
                    assert_eq!(upstream.queries.len(), 1);
                    assert_eq!(upstream.queries[0].name, dns_name);
                    assert_eq!(original["cold"][position]["upstream_public_ecs"], false);
                    let Some(EdnsOption::Subnet(peer_ecs)) = upstream
                        .edns
                        .as_ref()
                        .and_then(|edns| edns.options().get(EdnsCode::Subnet))
                    else {
                        panic!("joint ECS daemon peer query omitted client ECS")
                    };
                    assert_eq!(peer_ecs.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
                    assert_eq!((peer_ecs.source_prefix(), peer_ecs.scope_prefix()), (24, 0));
                    let mut answer = Message::new(
                        upstream.metadata.id,
                        MessageType::Response,
                        upstream.metadata.op_code,
                    );
                    answer.queries.clone_from(&upstream.queries);
                    answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
                    answer.metadata.recursion_available = true;
                    answer.add_answer(Record::from_rdata(
                        upstream.queries[0].name.clone(),
                        inputs["ttl"].as_u64().unwrap() as u32,
                        RData::A(A(inputs["answers"][view]
                            .as_str()
                            .unwrap()
                            .parse()
                            .unwrap())),
                    ));
                    peers[view]
                        .send_to(&answer.to_vec().unwrap(), origin)
                        .unwrap();
                }
                let (size, _) = clients[view].recv_from(&mut buffer).unwrap();
                let response = Message::from_vec(&buffer[..size]).unwrap();
                let row = &expected[position];
                assert_eq!(row["view"].as_u64(), Some(view as u64));
                assert_eq!(row["peer_requests"], if phase == "cold" { 1 } else { 0 });
                assert_eq!(row["ecs_scope"], if phase == "cold" { 0 } else { 32 });
                assert_eq!(
                    response.metadata.id,
                    inputs["first_id"].as_u64().unwrap() as u16 + view as u16
                );
                assert_eq!(response.metadata.response_code, ResponseCode::NoError);
                assert_eq!(response.answers.len(), 1);
                assert_eq!(
                    response.answers[0].data,
                    RData::A(A(row["address"].as_str().unwrap().parse().unwrap()))
                );
                let original_ttl = row["ttl"].as_u64().unwrap() as u32;
                if phase == "cold" {
                    assert_eq!(response.answers[0].ttl, original_ttl);
                } else {
                    assert!((1..=original_ttl).contains(&response.answers[0].ttl));
                }
                let Some(EdnsOption::Subnet(subnet)) = response
                    .edns
                    .as_ref()
                    .unwrap()
                    .options()
                    .get(EdnsCode::Subnet)
                else {
                    panic!("joint ECS daemon reply omitted public ECS")
                };
                assert_eq!(subnet.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
                assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
            }
        }
        for peer in &peers {
            peer.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(
                matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
            );
        }
        stop(&mut daemon);
    }
}

#[test]
fn s05_ecs_001_daemon_route_keeps_exact_source_entries_out_of_longer_source_hits() {
    exact_source_daemon_miss_trial(1, 25);
}

#[test]
fn s05_ecs_001_daemon_route_keeps_exact_source_entries_out_of_shorter_source_hits() {
    exact_source_daemon_miss_trial(2, 23);
}

fn exact_source_daemon_miss_trial(miss_index: usize, miss_source: u8) {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let rows = reference["rows"].as_array().unwrap();
    assert!(matches!((miss_index, miss_source), (1, 25) | (2, 23)));
    assert_eq!(reference["provenance"]["max_source"].as_u64(), Some(32));
    assert_eq!(rows[0]["wire_scope"].as_u64(), Some(24));
    assert_eq!(rows[0]["peer_requests"].as_u64(), Some(0));
    assert_eq!(
        rows[miss_index]["wire_address"].as_str(),
        Some(if miss_index == 1 {
            "192.0.2.24"
        } else {
            "192.0.2.99"
        })
    );
    assert_eq!(
        rows[miss_index]["wire_scope"],
        if miss_index == 1 { 24 } else { 0 }
    );
    assert_eq!(
        rows[miss_index]["peer_requests"],
        if miss_index == 1 { 0 } else { 1 }
    );
    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-forwarding.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":["ecs-special.lab.example.com"],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(&config, None, None, &["--ecs-max-v4", "32"]);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let wire = |index: usize| {
        let hex = rows[index]["query_hex"].as_str().unwrap();
        (0..hex.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let mut buffer = [0; 4096];

    client.send_to(&wire(0), listener).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    let Some(EdnsOption::Subnet(subnet)) = upstream
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("initial route query omitted ECS")
    };
    assert_eq!(subnet.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
    assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        120,
        RData::A(A("192.0.2.24".parse().unwrap())),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(subnet.addr(), 24, 32)));
    answer.set_edns(edns);
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let cold = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        cold.answers[0].data,
        RData::A(A("192.0.2.24".parse().unwrap()))
    );
    assert_eq!(cold.answers[0].ttl, 120);
    assert!(matches!(
        cold.edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Subnet)),
        Some(EdnsOption::Subnet(subnet))
            if (subnet.source_prefix(), subnet.scope_prefix()) == (24, 32)
    ));

    let mut repeat = Message::from_vec(&wire(0)).unwrap();
    repeat.metadata.id = 28404;
    client.send_to(&repeat.to_vec().unwrap(), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.id, 28404);
    assert_eq!(warm.answers[0].data, cold.answers[0].data);
    assert!(warm.answers[0].ttl > 0);
    let Some(EdnsOption::Subnet(warm_ecs)) =
        warm.edns.as_ref().unwrap().options().get(EdnsCode::Subnet)
    else {
        panic!("warm route reply omitted ECS")
    };
    assert_eq!(
        (warm_ecs.source_prefix(), warm_ecs.scope_prefix()),
        (24, 32)
    );
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    client.send_to(&wire(miss_index), listener).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    let Some(EdnsOption::Subnet(subnet)) = upstream
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("source-mismatch query omitted ECS")
    };
    assert_eq!(subnet.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
    assert_eq!(
        (subnet.source_prefix(), subnet.scope_prefix()),
        (miss_source, 0)
    );
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        90,
        RData::A(A("192.0.2.99".parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let miss = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        miss.metadata.id,
        rows[miss_index]["query_id"].as_u64().unwrap() as u16
    );
    assert_eq!(miss.metadata.response_code, ResponseCode::NoError);
    assert_eq!(miss.answers.len(), 1);
    assert_eq!(
        miss.answers[0].data,
        RData::A(A("192.0.2.99".parse().unwrap()))
    );
    assert_eq!(miss.answers[0].ttl, 90);
    let Some(EdnsOption::Subnet(miss_ecs)) =
        miss.edns.as_ref().unwrap().options().get(EdnsCode::Subnet)
    else {
        panic!("source-mismatch reply omitted ECS")
    };
    assert_eq!(
        (miss_ecs.source_prefix(), miss_ecs.scope_prefix()),
        (miss_source, 0)
    );
    assert_eq!(miss_ecs.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_covering_scope_precedes_exact_source_entry() {
    live_ecs_overlap_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-special-covering-live-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-special-covering-live-reference.json"),
        false,
        true,
    );
}

#[test]
fn s05_ecs_001_daemon_max_source_entry_is_covering() {
    capped_source_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-max-source-wire-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-max-source-wire-reference.json"),
        "--ecs-max-v4",
        (32, 32, 32),
    );
}

#[test]
fn s05_ecs_001_daemon_zero_source_entry_only_answers_zero_source_clients() {
    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-zero-forwarding.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":["ecs-zero.lab.example.com"],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(&config, None, None, &["--ecs-max-v4", "0"]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let name = Name::from_ascii("ecs-zero.lab.example.com.").unwrap();
    let query = |id, source| {
        let mut message = Message::new(id, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name.clone(), RecordType::A));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        let client_address = if source == 0 {
            "0.0.0.0"
        } else {
            "198.51.100.0"
        };
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                client_address.parse().unwrap(),
                source,
                0,
            )));
        message.set_edns(edns);
        message.to_vec().unwrap()
    };
    let mut buffer = [0; 4096];
    for (id, source, answer, expected_peer) in [
        (28600, 0, "192.0.2.10", true),
        (28601, 0, "192.0.2.10", false),
        (28602, 24, "192.0.2.24", true),
    ] {
        client.send_to(&query(id, source), listener).unwrap();
        if expected_peer {
            let (size, origin) = peer.recv_from(&mut buffer).unwrap();
            let upstream = Message::from_vec(&buffer[..size]).unwrap();
            let Some(EdnsOption::Subnet(subnet)) = upstream
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Subnet)
            else {
                panic!("source-zero peer query omitted ECS")
            };
            assert_eq!(subnet.addr(), "0.0.0.0".parse::<IpAddr>().unwrap());
            assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (0, 0));
            let mut response = Message::new(
                upstream.metadata.id,
                MessageType::Response,
                upstream.metadata.op_code,
            );
            response.queries.clone_from(&upstream.queries);
            response.metadata.recursion_desired = upstream.metadata.recursion_desired;
            response.metadata.recursion_available = true;
            response.add_answer(Record::from_rdata(
                name.clone(),
                120,
                RData::A(A(answer.parse().unwrap())),
            ));
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(subnet.addr(), 0, 32)));
            response.set_edns(edns);
            peer.send_to(&response.to_vec().unwrap(), origin).unwrap();
        }
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(response.metadata.id, id);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].data,
            RData::A(A(answer.parse().unwrap()))
        );
        let Some(EdnsOption::Subnet(subnet)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("source-zero client reply omitted ECS")
        };
        assert_eq!(subnet.source_prefix(), source);
        assert_eq!(subnet.scope_prefix(), 32);
        if !expected_peer {
            peer.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(matches!(
                peer.recv_from(&mut buffer),
                Err(error)
                    if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
    }
    let mut no_ecs = Message::new(28603, MessageType::Query, OpCode::Query);
    no_ecs.metadata.recursion_desired = true;
    no_ecs.add_query(Query::query(name.clone(), RecordType::A));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    no_ecs.set_edns(edns);
    client.send_to(&no_ecs.to_vec().unwrap(), listener).unwrap();
    let (size, origin) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert!(
        upstream
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
            .is_none()
    );
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
    answer.metadata.recursion_available = true;
    answer.add_answer(Record::from_rdata(
        name,
        120,
        RData::A(A("192.0.2.99".parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let response = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(response.metadata.id, 28603);
    assert_eq!(response.answers[0].data, answer.answers[0].data);
    assert!(
        response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
            .is_none()
    );
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_keeps_zero_source_and_global_entries_distinct() {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-zero-coexist-wire-reference.json"
    ))
    .unwrap();
    let rows = reference["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 8);
    assert_eq!(rows[0]["peer_requests"], 1);
    assert_eq!(rows[1]["peer_requests"], 0);

    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-zero-coexist-forwarding.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":["ecs-zero-coexist.lab.example.com"],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(&config, None, None, &["--ecs-max-v4", "32"]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buffer = [0; 4096];
    for (index, expected_answer, expected_scope) in [
        (0, "192.0.2.10", 32),
        (1, "192.0.2.20", 0),
        (2, "192.0.2.20", 0),
        (3, "192.0.2.20", 0),
    ] {
        let row = &rows[index];
        let query_hex = row["query_hex"].as_str().unwrap();
        let query = (0..query_hex.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&query_hex[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>();
        client.send_to(&query, listener).unwrap();
        if index < 2 {
            let (size, origin) = peer.recv_from(&mut buffer).unwrap();
            let upstream = Message::from_vec(&buffer[..size]).unwrap();
            let Some(EdnsOption::Subnet(subnet)) = upstream
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Subnet)
            else {
                panic!("candidate omitted the client ECS at its controlled peer")
            };
            let source = if index == 0 { 0 } else { 24 };
            let address = if index == 0 {
                "0.0.0.0"
            } else {
                "198.51.100.0"
            };
            assert_eq!(subnet.addr(), address.parse::<IpAddr>().unwrap());
            assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (source, 0));
            let mut answer = Message::new(
                upstream.metadata.id,
                MessageType::Response,
                upstream.metadata.op_code,
            );
            answer.queries.clone_from(&upstream.queries);
            answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                upstream.queries[0].name.clone(),
                120,
                RData::A(A(expected_answer.parse().unwrap())),
            ));
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    subnet.addr(),
                    source,
                    expected_scope,
                )));
            answer.set_edns(edns);
            peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
        }
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(
            response.metadata.id,
            row["query_id"].as_u64().unwrap() as u16
        );
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].data,
            RData::A(A(expected_answer.parse().unwrap()))
        );
        assert!(response.answers[0].ttl > 0 && response.answers[0].ttl <= 120);
        let Some(EdnsOption::Subnet(subnet)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("candidate client response omitted ECS")
        };
        assert_eq!(
            subnet.addr(),
            row["query_address"]
                .as_str()
                .unwrap()
                .parse::<IpAddr>()
                .unwrap()
        );
        assert_eq!(
            subnet.source_prefix(),
            row["query_source"].as_u64().unwrap() as u8
        );
        assert_eq!(subnet.scope_prefix(), expected_scope);
        if index >= 2 {
            peer.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(matches!(
                peer.recv_from(&mut buffer),
                Err(error)
                    if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
    }
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_chronological_zero_and_global_default_peer() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-chronological-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-chronological-reference.json"
    ))
    .unwrap();
    let original = &reference["trials"][0];
    assert_eq!(original["peer_requests"], serde_json::json!([1, 1, 0, 0]));
    assert_eq!(original["client_addresses"][2], "192.0.2.10");
    assert!(original["client_scopes"][2].is_null());
    assert!(!original["source_zero_upstream_ecs"].as_bool().unwrap());

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (mut daemon, listener) =
        start_default_udp(peer.local_addr().unwrap(), &["--ecs-max-v4", "32"]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buffer = [0; 4096];
    let steps = inputs["steps"].as_array().unwrap();
    let queries = original["client_queries"].as_array().unwrap();
    for (index, (step, query_hex)) in steps.iter().zip(queries).enumerate() {
        let query = query_hex.as_str().unwrap();
        let query = (0..query.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&query[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>();
        client.send_to(&query, listener).unwrap();
        if index < 2 {
            let (size, origin) = peer.recv_from(&mut buffer).unwrap();
            let upstream = Message::from_vec(&buffer[..size]).unwrap();
            let Some(EdnsOption::Subnet(subnet)) = upstream
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Subnet)
            else {
                panic!("candidate omitted ECS at the controlled peer")
            };
            let source = step["client_ecs"]["source"].as_u64().unwrap() as u8;
            let address = step["client_ecs"]["address"]
                .as_str()
                .unwrap()
                .parse::<IpAddr>()
                .unwrap();
            assert_eq!(subnet.addr(), address);
            assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (source, 0));
            let mut answer = Message::new(
                upstream.metadata.id,
                MessageType::Response,
                upstream.metadata.op_code,
            );
            answer.queries.clone_from(&upstream.queries);
            answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                upstream.queries[0].name.clone(),
                inputs["ttl"].as_u64().unwrap() as u32,
                RData::A(A(step["peer_reply"]["answer"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap())),
            ));
            let ecs = &step["peer_reply"]["ecs"];
            let mut edns = Edns::new();
            edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    ecs["address"].as_str().unwrap().parse().unwrap(),
                    ecs["source"].as_u64().unwrap() as u8,
                    ecs["scope"].as_u64().unwrap() as u8,
                )));
            answer.set_edns(edns);
            peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
        }
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(
            response.metadata.id,
            inputs["first_id"].as_u64().unwrap() as u16 + index as u16
        );
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        let expected = if index == 0 {
            "192.0.2.10"
        } else {
            "192.0.2.20"
        };
        assert_eq!(
            response.answers[0].data,
            RData::A(A(expected.parse().unwrap()))
        );
        assert!(response.answers[0].ttl > 0 && response.answers[0].ttl <= 120);
        let Some(EdnsOption::Subnet(subnet)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("candidate client response omitted ECS")
        };
        let source = step["client_ecs"]["source"].as_u64().unwrap() as u8;
        let address = step["client_ecs"]["address"]
            .as_str()
            .unwrap()
            .parse::<IpAddr>()
            .unwrap();
        assert_eq!(subnet.addr(), address);
        assert_eq!(subnet.source_prefix(), source);
        assert_eq!(subnet.scope_prefix(), if index == 0 { 32 } else { 0 });
        if index >= 2 {
            peer.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(matches!(peer.recv_from(&mut buffer), Err(error)
                if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
    }
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_broad_first_prevents_narrow_peer_fill() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-overlap-reverse-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-overlap-reverse-reference.json"
    ))
    .unwrap();
    assert_eq!(
        reference["comparison"]["peer_requests"],
        serde_json::json!([1, 0, 0])
    );
    assert_eq!(reference["trial"]["retained"].as_array().unwrap().len(), 1);

    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-overlap-reverse-forwarding.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[inputs["name"].as_str().unwrap()],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(&config, None, None, &["--ecs-max-v4", "24"]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let rows = reference["trial"]["rows"].as_array().unwrap();
    let mut buffer = [0; 4096];
    for (index, row) in rows.iter().enumerate() {
        let query_hex = row["query_hex"].as_str().unwrap();
        let query = (0..query_hex.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&query_hex[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>();
        client.send_to(&query, listener).unwrap();
        if index == 0 {
            let (size, origin) = peer.recv_from(&mut buffer).unwrap();
            let upstream = Message::from_vec(&buffer[..size]).unwrap();
            let Some(EdnsOption::Subnet(subnet)) = upstream
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Subnet)
            else {
                panic!("candidate broad-first peer query omitted ECS")
            };
            assert_eq!(subnet.addr(), "198.51.101.0".parse::<IpAddr>().unwrap());
            assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
            let mut answer = Message::new(
                upstream.metadata.id,
                MessageType::Response,
                upstream.metadata.op_code,
            );
            answer.queries.clone_from(&upstream.queries);
            answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                upstream.queries[0].name.clone(),
                120,
                RData::A(A("192.0.2.16".parse().unwrap())),
            ));
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(subnet.addr(), 24, 16)));
            answer.set_edns(edns);
            peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
        }
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(
            response.metadata.id,
            inputs["first_id"].as_u64().unwrap() as u16 + index as u16
        );
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].data,
            RData::A(A("192.0.2.16".parse().unwrap()))
        );
        assert!((1..=120).contains(&response.answers[0].ttl));
        let Some(EdnsOption::Subnet(subnet)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("candidate broad-first client reply omitted ECS")
        };
        assert_eq!(
            subnet.addr(),
            inputs["steps"][index]["address"]
                .as_str()
                .unwrap()
                .parse::<IpAddr>()
                .unwrap()
        );
        assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 16));
        if index > 0 {
            peer.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(matches!(
                peer.recv_from(&mut buffer),
                Err(error)
                    if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
    }
    stop(&mut daemon);
}

#[test]
fn s05_cache_admission_001_daemon_evicts_oldest_live_peer_answer() {
    cache_admission_daemon_trial(
        include_str!("../../../evidence/s05/resolver-cache-admission-inputs.json"),
        include_str!("../../../evidence/s05/resolver-cache-admission-reference.json"),
        false,
    );
}

#[test]
fn s05_cache_maintenance_001_daemon_matches_post_maintenance_peer_work() {
    cache_admission_daemon_trial(
        include_str!("../../../evidence/s05/resolver-cache-maintenance-inputs.json"),
        include_str!("../../../evidence/s05/resolver-cache-maintenance-reference.json"),
        true,
    );
}

fn cache_admission_daemon_trial(input_json: &str, reference_json: &str, maintenance: bool) {
    let inputs: serde_json::Value = serde_json::from_str(input_json).unwrap();
    let reference: serde_json::Value = serde_json::from_str(reference_json).unwrap();
    let original_counts = if maintenance {
        serde_json::json!([1, 0, 1, 0, 0, 1])
    } else {
        serde_json::json!([1, 0, 1, 0, 0])
    };
    assert_eq!(reference["comparison"]["peer_requests"], original_counts);
    if maintenance {
        assert_eq!(
            reference["comparison"]["cache_entries"],
            serde_json::json!([1, 1, 2, 2, 1, 2])
        );
        assert_eq!(reference["trial"]["maintenance"]["removed_entries"], 1);
        assert_eq!(reference["trial"]["maintenance"]["cache_entries"], 1);
    } else {
        assert_eq!(
            reference["comparison"]["cache_entries"],
            serde_json::json!([1, 1, 2, 2, 2])
        );
    }

    let scratch = Scratch::new();
    let config = scratch.0.join("cache-admission.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":inputs["names"],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) =
        start_with_options(&config, None, None, &["--forwarder-cache-entries", "1"]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let rows = reference["trial"]["rows"].as_array().unwrap();
    let decode_hex = |value: &str| {
        (0..value.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let mut buffer = [0; 4096];
    let mut peer_requests = 0;
    for (index, row) in rows.iter().enumerate() {
        if maintenance && index == 2 {
            thread::sleep(Duration::from_millis(
                inputs["age_gap_ms"].as_u64().unwrap(),
            ));
        }
        let name_index = usize::from(row["step"].as_str().unwrap() == "b");
        client
            .send_to(&decode_hex(row["query_hex"].as_str().unwrap()), listener)
            .unwrap();
        if index == 0 || index == 2 || index == (if maintenance { 5 } else { 4 }) {
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (size, origin) = peer.recv_from(&mut buffer).unwrap();
            let query = Message::from_vec(&buffer[..size]).unwrap();
            let expected_name = inputs["names"][name_index].as_str().unwrap();
            assert_eq!(
                query.queries[0].name.to_ascii(),
                format!("{expected_name}.")
            );
            let mut answer = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            answer.queries.clone_from(&query.queries);
            answer.metadata.recursion_desired = query.metadata.recursion_desired;
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                query.queries[0].name.clone(),
                inputs["ttl"].as_u64().unwrap() as u32,
                RData::A(A(inputs["answers"][name_index]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap())),
            ));
            let mut edns = Edns::new();
            edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
            answer.set_edns(edns);
            peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
            peer_requests += 1;
        }
        let (size, origin) = client.recv_from(&mut buffer).unwrap();
        assert_eq!(origin, listener);
        let reply = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(
            reply.metadata.id,
            inputs["first_id"].as_u64().unwrap() as u16 + index as u16
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(reply.metadata.recursion_available);
        assert!(reply.metadata.recursion_desired);
        assert!(!reply.metadata.authoritative);
        assert_eq!(reply.queries.len(), 1);
        assert_eq!(
            reply.queries[0].name.to_ascii(),
            format!("{}.", inputs["names"][name_index].as_str().unwrap())
        );
        assert_eq!(reply.queries[0].query_type, RecordType::A);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(
            reply.answers[0].data,
            RData::A(A(inputs["answers"][name_index]
                .as_str()
                .unwrap()
                .parse()
                .unwrap()))
        );
        assert!((1..=120).contains(&reply.answers[0].ttl));
        let expected_peer_requests = if maintenance {
            [1, 1, 2, 2, 2, 3][index]
        } else {
            [1, 1, 2, 2, 3][index]
        };
        assert_eq!(peer_requests, expected_peer_requests);
        if index == 1 || index == 3 || (maintenance && index == 4) {
            peer.set_read_timeout(Some(Duration::from_millis(
                inputs["observation_ms"].as_u64().unwrap(),
            )))
            .unwrap();
            assert!(matches!(peer.recv_from(&mut buffer), Err(error)
                if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
        }
    }
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_keeps_concurrently_primed_narrow_scope() {
    concurrent_ecs_overlap_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-overlap-concurrent-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-overlap-concurrent-reference.json"),
        24,
        "192.0.2.16",
        "192.0.2.24",
        16,
    );
}

#[test]
fn s05_ecs_001_daemon_keeps_concurrently_primed_ipv6_narrow_scope() {
    concurrent_ecs_overlap_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-v6-overlap-concurrent-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-v6-overlap-concurrent-reference.json"),
        56,
        "192.0.2.48",
        "192.0.2.56",
        48,
    );
}

fn concurrent_ecs_overlap_daemon_trial(
    input_json: &str,
    reference_json: &str,
    source: u8,
    original_answer: &str,
    rust_answer: &str,
    original_scope: u8,
) {
    let inputs: serde_json::Value = serde_json::from_str(input_json).unwrap();
    let reference: serde_json::Value = serde_json::from_str(reference_json).unwrap();
    assert_eq!(inputs["concurrent_priming"], true);
    assert_eq!(
        reference["comparison"]["peer_requests"],
        serde_json::json!([1, 1, 0])
    );
    assert_eq!(
        reference["comparison"]["responses"][2]["answer"],
        original_answer
    );
    assert_eq!(
        reference["comparison"]["responses"][2]["scope"],
        original_scope
    );
    assert_eq!(reference["trial"]["retained"].as_array().unwrap().len(), 2);

    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-overlap-concurrent.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[inputs["name"].as_str().unwrap()],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(
        &config,
        None,
        None,
        if source == 56 {
            &["--ecs-max-v6", "56"]
        } else {
            &["--ecs-max-v4", "24"]
        },
    );
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let rows = reference["trial"]["rows"].as_array().unwrap();
    let steps = inputs["steps"].as_array().unwrap();
    let decode_hex = |value: &str| {
        (0..value.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    for row in rows.iter().take(2) {
        client
            .send_to(&decode_hex(row["query_hex"].as_str().unwrap()), listener)
            .unwrap();
    }
    let mut buffer = [0; 4096];
    let mut priming: [Option<(Message, SocketAddr)>; 2] = std::array::from_fn(|_| None);
    for _ in 0..2 {
        let (size, origin) = peer.recv_from(&mut buffer).unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        let Some(EdnsOption::Subnet(subnet)) = upstream
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("concurrent overlap peer query omitted ECS")
        };
        let index = steps[..2]
            .iter()
            .position(|step| {
                subnet.addr() == step["address"].as_str().unwrap().parse::<IpAddr>().unwrap()
            })
            .expect("unexpected concurrent overlap peer source");
        assert!(
            priming[index].is_none(),
            "duplicate concurrent overlap peer source"
        );
        assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (source, 0));
        priming[index] = Some((upstream, origin));
    }
    for index in 0..2 {
        let (upstream, origin) = priming[index].take().unwrap();
        let mut answer = Message::new(
            upstream.metadata.id,
            MessageType::Response,
            upstream.metadata.op_code,
        );
        answer.queries.clone_from(&upstream.queries);
        answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
        answer.metadata.recursion_available = true;
        answer.add_answer(Record::from_rdata(
            upstream.queries[0].name.clone(),
            inputs["ttl"].as_u64().unwrap() as u32,
            RData::A(A(steps[index]["peer_answer"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap())),
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                steps[index]["address"].as_str().unwrap().parse().unwrap(),
                source,
                steps[index]["peer_scope"].as_u64().unwrap() as u8,
            )));
        answer.set_edns(edns);
        peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(
            response.metadata.id,
            inputs["first_id"].as_u64().unwrap() as u16 + index as u16
        );
        assert_eq!(
            response.answers[0].data,
            RData::A(A(steps[index]["peer_answer"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap()))
        );
    }
    client
        .send_to(
            &decode_hex(rows[2]["query_hex"].as_str().unwrap()),
            listener,
        )
        .unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let response = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        response.metadata.id,
        inputs["first_id"].as_u64().unwrap() as u16 + 2
    );
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        response.answers[0].data,
        RData::A(A(rust_answer.parse().unwrap()))
    );
    let Some(EdnsOption::Subnet(subnet)) = response
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("concurrent narrow client reply omitted ECS")
    };
    assert_eq!(
        subnet.addr(),
        steps[2]["address"]
            .as_str()
            .unwrap()
            .parse::<IpAddr>()
            .unwrap()
    );
    assert_eq!(
        (subnet.source_prefix(), subnet.scope_prefix()),
        (source, source)
    );
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(matches!(peer.recv_from(&mut buffer), Err(error)
        if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_replays_pinned_refused_fallback() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-refused-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-refused-reference.json"
    ))
    .unwrap();
    assert_eq!(
        reference["comparison"]["peer_requests"],
        serde_json::json!([2, 0])
    );
    assert_eq!(
        reference["comparison"]["fallback_peer_ecs"],
        serde_json::Value::Null
    );

    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-refused-pinned.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[inputs["name"].as_str().unwrap()],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(&config, None, None, &["--ecs-max-v4", "24"]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let decode_hex = |value: &str| {
        (0..value.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let rows = reference["trial"]["rows"].as_array().unwrap();
    let mut buffer = [0; 4096];
    client
        .send_to(
            &decode_hex(rows[0]["query_hex"].as_str().unwrap()),
            listener,
        )
        .unwrap();

    let (size, origin) = peer.recv_from(&mut buffer).unwrap();
    let first = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(first.queries.len(), 1);
    let Some(EdnsOption::Subnet(subnet)) =
        first.edns.as_ref().unwrap().options().get(EdnsCode::Subnet)
    else {
        panic!("initial forwarded request omitted ECS")
    };
    assert_eq!(subnet.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
    assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
    let mut refused = Message::new(
        first.metadata.id,
        MessageType::Response,
        first.metadata.op_code,
    );
    refused.queries.clone_from(&first.queries);
    refused.metadata.recursion_desired = first.metadata.recursion_desired;
    refused.metadata.recursion_available = true;
    refused.metadata.response_code = ResponseCode::Refused;
    let mut edns = Edns::new();
    edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
    refused.set_edns(edns);
    peer.send_to(&refused.to_vec().unwrap(), origin).unwrap();

    let (size, origin) = peer.recv_from(&mut buffer).unwrap();
    let fallback = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(fallback.queries, first.queries);
    assert!(
        fallback
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
            .is_none()
    );
    let mut answer = Message::new(
        fallback.metadata.id,
        MessageType::Response,
        fallback.metadata.op_code,
    );
    answer.queries.clone_from(&fallback.queries);
    answer.metadata.recursion_desired = fallback.metadata.recursion_desired;
    answer.metadata.recursion_available = true;
    answer.add_answer(Record::from_rdata(
        fallback.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["answer"].as_str().unwrap().parse().unwrap())),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
    answer.set_edns(edns);
    peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();

    for (offset, row) in rows.iter().enumerate() {
        if offset == 1 {
            client
                .send_to(&decode_hex(row["query_hex"].as_str().unwrap()), listener)
                .unwrap();
        }
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let reply = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(reply.metadata.id, row["id"].as_u64().unwrap() as u16);
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].data, answer.answers[0].data);
        assert_eq!(reply.answers[0].ttl, inputs["ttl"].as_u64().unwrap() as u32);
        let Some(EdnsOption::Subnet(subnet)) =
            reply.edns.as_ref().unwrap().options().get(EdnsCode::Subnet)
        else {
            panic!("client reply omitted ECS")
        };
        assert_eq!(subnet.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
        assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
    }
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_zero_source_replays_pinned_client_query() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-zero-wire-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-zero-wire-reference.json"
    ))
    .unwrap();
    assert!(reference["comparison"]["outbound_ecs"].is_null());
    assert_eq!(reference["comparison"]["cold_ecs"]["source"], 0);
    assert_eq!(reference["comparison"]["cold_ecs"]["scope"], 0);
    assert!(reference["comparison"]["warm_ecs"].is_null());
    assert_eq!(reference["comparison"]["peer_requests"], 1);

    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-zero-pinned.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[inputs["name"].as_str().unwrap()],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(&config, None, None, &["--ecs-max-v4", "0"]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let decode_hex = |value: &str| {
        (0..value.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let cold_query = decode_hex(reference["trial"]["cold"]["query_hex"].as_str().unwrap());
    let warm_query = decode_hex(reference["trial"]["warm"]["query_hex"].as_str().unwrap());
    let mut buffer = [0; 4096];
    client.send_to(&cold_query, listener).unwrap();
    let (size, origin) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.queries.len(), 1);
    let Some(EdnsOption::Subnet(subnet)) = upstream
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("source-zero Rust query omitted ECS")
    };
    assert_eq!(subnet.addr(), "0.0.0.0".parse::<IpAddr>().unwrap());
    assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (0, 0));
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
    answer.metadata.recursion_available = true;
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["answer"].as_str().unwrap().parse().unwrap())),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
    answer.set_edns(edns);
    peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();

    for (wire, id) in [
        (&cold_query, inputs["first_id"].as_u64().unwrap() as u16),
        (&warm_query, inputs["first_id"].as_u64().unwrap() as u16 + 1),
    ] {
        if id != inputs["first_id"].as_u64().unwrap() as u16 {
            client.send_to(wire, listener).unwrap();
        }
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(response.metadata.id, id);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].data, answer.answers[0].data);
        assert_eq!(
            response.answers[0].ttl,
            inputs["ttl"].as_u64().unwrap() as u32
        );
        let Some(EdnsOption::Subnet(reply_ecs)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("source-zero Rust reply omitted client ECS")
        };
        assert_eq!(reply_ecs.addr(), "0.0.0.0".parse::<IpAddr>().unwrap());
        assert_eq!(
            (reply_ecs.source_prefix(), reply_ecs.scope_prefix()),
            (0, 0)
        );
    }
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    stop(&mut daemon);
}

fn capped_source_daemon_trial(
    inputs_text: &str,
    reference_text: &str,
    max_flag: &str,
    expected: (u8, u8, u8),
) {
    let inputs: serde_json::Value = serde_json::from_str(inputs_text).unwrap();
    let reference: serde_json::Value = serde_json::from_str(reference_text).unwrap();
    let (client_source, max_source, peer_scope) = expected;
    assert_eq!(
        inputs["client_source"].as_u64(),
        Some(u64::from(client_source))
    );
    assert_eq!(inputs["max_source"].as_u64(), Some(u64::from(max_source)));
    assert_eq!(inputs["peer_scope"].as_u64(), Some(u64::from(peer_scope)));
    let original = &reference["comparison"];
    assert_eq!(original["outbound_source"], max_source);
    assert_eq!(
        (
            original["cold"]["source"].as_u64(),
            original["cold"]["scope"].as_u64()
        ),
        (Some(u64::from(max_source)), Some(u64::from(peer_scope)))
    );
    assert_eq!(
        (
            original["warm"]["source"].as_u64(),
            original["warm"]["scope"].as_u64()
        ),
        (Some(u64::from(client_source)), Some(u64::from(max_source)))
    );
    assert_eq!(original["peer_requests"], 1);

    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-cap-forwarding.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[inputs["name"].as_str().unwrap()],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let maximum = max_source.to_string();
    let (mut daemon, listener) = start_with_options(&config, None, None, &[max_flag, &maximum]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let decode_hex = |value: &str| {
        (0..value.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let cold_query = decode_hex(reference["trial"]["cold"]["query_hex"].as_str().unwrap());
    let warm_query = decode_hex(reference["trial"]["warm"]["query_hex"].as_str().unwrap());
    let client_address: IpAddr = inputs["client_address"].as_str().unwrap().parse().unwrap();
    let upstream_address = IpNet::new(client_address, max_source)
        .unwrap()
        .trunc()
        .addr();
    let mut buffer = [0; 4096];
    client.send_to(&cold_query, listener).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    let Some(EdnsOption::Subnet(subnet)) = upstream
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("capped upstream query omitted ECS")
    };
    assert_eq!(subnet.addr(), upstream_address);
    assert_eq!(
        (subnet.source_prefix(), subnet.scope_prefix()),
        (max_source, 0)
    );
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
    answer.metadata.recursion_available = true;
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["answer"].as_str().unwrap().parse().unwrap())),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            subnet.addr(),
            max_source,
            peer_scope,
        )));
    answer.set_edns(edns);
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();

    for (wire, id) in [
        (&cold_query, inputs["first_id"].as_u64().unwrap() as u16),
        (&warm_query, inputs["first_id"].as_u64().unwrap() as u16 + 1),
    ] {
        if id != inputs["first_id"].as_u64().unwrap() as u16 {
            client.send_to(wire, listener).unwrap();
        }
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(response.metadata.id, id);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].data, answer.answers[0].data);
        assert_eq!(
            response.answers[0].ttl,
            inputs["ttl"].as_u64().unwrap() as u32
        );
        let Some(EdnsOption::Subnet(reply_ecs)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("capped route reply omitted ECS")
        };
        assert_eq!(reply_ecs.addr(), client_address);
        assert_eq!(
            (reply_ecs.source_prefix(), reply_ecs.scope_prefix()),
            (client_source, peer_scope)
        );
    }
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_caps_upstream_source_and_preserves_reported_scope() {
    capped_source_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-cap-wire-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-cap-wire-reference.json"),
        "--ecs-max-v4",
        (25, 24, 32),
    );
}

#[test]
fn s05_ecs_001_daemon_ipv6_cap_preserves_reported_scope() {
    capped_source_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-v6-cap-wire-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-v6-cap-wire-reference.json"),
        "--ecs-max-v6",
        (64, 56, 128),
    );
}

#[test]
fn s05_ecs_001_daemon_chooses_live_narrow_scope_over_broad_scope() {
    live_ecs_overlap_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-overlap-live-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-overlap-live-reference.json"),
        false,
        false,
    );
}

#[test]
fn s05_ecs_001_daemon_uses_covered_socket_client_for_cache_selection() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (mut daemon, listener) =
        start_default_udp(peer.local_addr().unwrap(), &["--ecs-max-v4", "32"]);
    let lower = UdpSocket::bind("127.0.0.8:0").unwrap();
    let upper = UdpSocket::bind("127.0.0.200:0").unwrap();
    for client in [&lower, &upper] {
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    let name = Name::from_ascii("ecs-covering-client.lab.example.com.").unwrap();
    let ecs_address: IpAddr = "127.0.0.0".parse().unwrap();
    let steps = [
        (&lower, 25, Some((25, "192.0.2.25")), 25, "192.0.2.25"),
        // The pinned server refetches this /24 despite the live /25; the
        // socket client is inside that /25, so RFC 7871 selects it.
        (&lower, 24, None, 25, "192.0.2.25"),
        (&upper, 24, Some((24, "192.0.2.24")), 24, "192.0.2.24"),
        (&lower, 24, None, 25, "192.0.2.25"),
    ];
    let mut buffer = [0; 4096];
    for (index, (client, source_prefix, peer_answer, reply_scope, expected_a)) in
        steps.into_iter().enumerate()
    {
        let id = 29100 + index as u16;
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name.clone(), RecordType::A));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                ecs_address,
                source_prefix,
                0,
            )));
        query.set_edns(edns);
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();

        if let Some((peer_scope, answer_ip)) = peer_answer {
            let (size, origin) = peer.recv_from(&mut buffer).unwrap();
            let upstream = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(upstream.queries, query.queries);
            let Some(EdnsOption::Subnet(subnet)) = upstream
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Subnet)
            else {
                panic!("covered-client peer query omitted ECS")
            };
            assert_eq!(subnet.addr(), ecs_address);
            assert_eq!(
                (subnet.source_prefix(), subnet.scope_prefix()),
                (source_prefix, 0)
            );
            let mut answer = Message::new(
                upstream.metadata.id,
                MessageType::Response,
                upstream.metadata.op_code,
            );
            answer.queries.clone_from(&upstream.queries);
            answer.metadata.recursion_desired = true;
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                name.clone(),
                120,
                RData::A(A(answer_ip.parse().unwrap())),
            ));
            let mut peer_edns = Edns::new();
            peer_edns.set_max_payload(1232);
            peer_edns
                .options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    ecs_address,
                    source_prefix,
                    peer_scope,
                )));
            answer.set_edns(peer_edns);
            peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
        }

        let (size, source) = client.recv_from(&mut buffer).unwrap();
        assert_eq!(source, listener);
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(response.metadata.id, id);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].data,
            RData::A(A(expected_a.parse().unwrap()))
        );
        let Some(EdnsOption::Subnet(subnet)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("covered-client response omitted ECS")
        };
        assert_eq!(subnet.addr(), ecs_address);
        assert_eq!(
            (subnet.source_prefix(), subnet.scope_prefix()),
            (source_prefix, reply_scope)
        );
    }
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_chooses_live_ipv6_narrow_scope_over_broad_scope() {
    live_ecs_overlap_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-v6-overlap-live-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-v6-overlap-live-reference.json"),
        true,
        false,
    );
}

fn live_ecs_overlap_daemon_trial(
    inputs: &str,
    reference: &str,
    ipv6: bool,
    exact_source_covering: bool,
) {
    let inputs: serde_json::Value = serde_json::from_str(inputs).unwrap();
    let reference: serde_json::Value = serde_json::from_str(reference).unwrap();
    let steps = inputs["steps"].as_array().unwrap();
    let original = reference["trial"]["rows"].as_array().unwrap();
    let source_prefix = if ipv6 { 56 } else { 24 };
    let broad_scope = if ipv6 { 48 } else { 16 };
    assert_eq!(
        inputs.get("family").and_then(serde_json::Value::as_u64),
        ipv6.then_some(6)
    );
    assert_eq!(
        inputs.get("variant").and_then(serde_json::Value::as_str),
        exact_source_covering.then_some("exact-source-covering")
    );
    assert_eq!(
        inputs["max_source"],
        if exact_source_covering {
            32
        } else {
            source_prefix
        }
    );
    assert_eq!(steps.len(), 3);
    assert_eq!(original[2]["peer_requests"], 0);
    assert_eq!(
        reference["comparison"]["responses"][2]["answer"],
        steps[1]["peer_answer"]
    );
    assert_eq!(
        reference["comparison"]["responses"][2]["scope"],
        broad_scope
    );
    assert_eq!(reference["trial"]["retained"].as_array().unwrap().len(), 2);

    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-overlap-live.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[inputs["name"].as_str().unwrap()],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let ecs_option = if ipv6 {
        &["--ecs-max-v6", "56"][..]
    } else if exact_source_covering {
        &["--ecs-max-v4", "32"][..]
    } else {
        &["--ecs-max-v4", "24"][..]
    };
    let (mut daemon, listener) = start_with_options(&config, None, None, ecs_option);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let decode_hex = |value: &str| {
        (0..value.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let mut buffer = [0; 4096];
    for (index, (step, row)) in steps.iter().zip(original).enumerate() {
        assert_eq!(step["id"], row["id"]);
        client
            .send_to(&decode_hex(row["query_hex"].as_str().unwrap()), listener)
            .unwrap();
        if index < 2 {
            let (size, origin) = peer.recv_from(&mut buffer).unwrap();
            let upstream = Message::from_vec(&buffer[..size]).unwrap();
            let Some(EdnsOption::Subnet(subnet)) = upstream
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Subnet)
            else {
                panic!("overlap peer query omitted ECS")
            };
            assert_eq!(
                subnet.addr(),
                step["address"].as_str().unwrap().parse::<IpAddr>().unwrap()
            );
            assert_eq!(
                (subnet.source_prefix(), subnet.scope_prefix()),
                (source_prefix, 0)
            );
            let mut answer = Message::new(
                upstream.metadata.id,
                MessageType::Response,
                upstream.metadata.op_code,
            );
            answer.queries.clone_from(&upstream.queries);
            answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                upstream.queries[0].name.clone(),
                inputs["ttl"].as_u64().unwrap() as u32,
                RData::A(A(step["peer_answer"].as_str().unwrap().parse().unwrap())),
            ));
            let mut edns = Edns::new();
            edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    subnet.addr(),
                    source_prefix,
                    step["peer_scope"].as_u64().unwrap() as u8,
                )));
            answer.set_edns(edns);
            peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
        }
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(
            response.metadata.id,
            inputs["first_id"].as_u64().unwrap() as u16 + index as u16
        );
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        let expected_answer = if index == 2 {
            steps[if exact_source_covering { 1 } else { 0 }]["peer_answer"]
                .as_str()
                .unwrap()
        } else {
            step["peer_answer"].as_str().unwrap()
        };
        assert_eq!(
            response.answers[0].data,
            RData::A(A(expected_answer.parse().unwrap()))
        );
        assert_eq!(
            response.answers[0].ttl,
            inputs["ttl"].as_u64().unwrap() as u32
        );
        let Some(EdnsOption::Subnet(subnet)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("overlap client reply omitted ECS")
        };
        assert_eq!(
            subnet.addr(),
            step["address"].as_str().unwrap().parse::<IpAddr>().unwrap()
        );
        let expected_scope = if index == 2 {
            if exact_source_covering {
                broad_scope
            } else {
                source_prefix
            }
        } else {
            step["peer_scope"].as_u64().unwrap() as u8
        };
        assert_eq!(
            (subnet.source_prefix(), subnet.scope_prefix()),
            (source_prefix, expected_scope)
        );
    }
    let mut broad_again =
        Message::from_vec(&decode_hex(original[1]["query_hex"].as_str().unwrap())).unwrap();
    broad_again.metadata.id = inputs["first_id"].as_u64().unwrap() as u16 + 3;
    client
        .send_to(&broad_again.to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let response = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(response.metadata.id, broad_again.metadata.id);
    assert_eq!(
        response.answers[0].data,
        RData::A(A(steps[1]["peer_answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    let Some(EdnsOption::Subnet(subnet)) = response
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("retained broad reply omitted ECS")
    };
    assert_eq!(
        (subnet.source_prefix(), subnet.scope_prefix()),
        (source_prefix, broad_scope)
    );
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_daemon_uses_live_narrow_scope_after_broad_expiry() {
    natural_ecs_expiry_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-overlap-expiry-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-overlap-expiry-reference.json"),
        true,
    );
}

#[test]
fn s05_ecs_001_daemon_uses_live_broad_scope_after_narrow_expiry() {
    natural_ecs_expiry_daemon_trial(
        include_str!("../../../evidence/s05/resolver-ecs-overlap-narrow-expiry-inputs.json"),
        include_str!("../../../evidence/s05/resolver-ecs-overlap-narrow-expiry-reference.json"),
        false,
    );
}

fn natural_ecs_expiry_daemon_trial(inputs: &str, reference: &str, narrow_live: bool) {
    let inputs: serde_json::Value = serde_json::from_str(inputs).unwrap();
    let reference: serde_json::Value = serde_json::from_str(reference).unwrap();
    let steps = inputs["steps"].as_array().unwrap();
    let original = reference["trial"]["rows"].as_array().unwrap();
    assert_eq!(steps.len(), 3);
    assert_eq!(
        original[2]["peer_requests"],
        if narrow_live { 1 } else { 0 }
    );
    assert_eq!(
        reference["comparison"]["responses"][2]["answer"],
        if narrow_live {
            "192.0.2.99"
        } else {
            "192.0.2.16"
        }
    );
    assert_eq!(
        reference["comparison"]["responses"][2]["scope"],
        if narrow_live { 0 } else { 16 }
    );
    assert_eq!(reference["trial"]["retained"][0]["expired"], narrow_live);
    assert_eq!(reference["trial"]["retained"][1]["expired"], !narrow_live);

    let scratch = Scratch::new();
    let config = scratch.0.join("ecs-overlap-expiry.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[inputs["name"].as_str().unwrap()],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(&config, None, None, &["--ecs-max-v4", "24"]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let decode_hex = |value: &str| {
        (0..value.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let mut buffer = [0; 4096];
    for (index, step) in steps.iter().take(2).enumerate() {
        client
            .send_to(
                &decode_hex(original[index]["query_hex"].as_str().unwrap()),
                listener,
            )
            .unwrap();
        let (size, origin) = peer.recv_from(&mut buffer).unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        let Some(EdnsOption::Subnet(subnet)) = upstream
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("expiry priming peer query omitted ECS")
        };
        assert_eq!(
            subnet.addr(),
            step["address"].as_str().unwrap().parse::<IpAddr>().unwrap()
        );
        assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
        let mut answer = Message::new(
            upstream.metadata.id,
            MessageType::Response,
            upstream.metadata.op_code,
        );
        answer.queries.clone_from(&upstream.queries);
        answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
        answer.metadata.recursion_available = true;
        answer.add_answer(Record::from_rdata(
            upstream.queries[0].name.clone(),
            step["peer_ttl"].as_u64().unwrap() as u32,
            RData::A(A(step["peer_answer"].as_str().unwrap().parse().unwrap())),
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                subnet.addr(),
                24,
                step["peer_scope"].as_u64().unwrap() as u8,
            )));
        answer.set_edns(edns);
        peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(
            response.metadata.id,
            inputs["first_id"].as_u64().unwrap() as u16 + index as u16
        );
        assert_eq!(response.answers[0].data, answer.answers[0].data);
        assert_eq!(
            response.answers[0].ttl,
            step["peer_ttl"].as_u64().unwrap() as u32
        );
        let Some(EdnsOption::Subnet(reply_ecs)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("expiry priming client reply omitted ECS")
        };
        assert_eq!(reply_ecs.addr(), subnet.addr());
        assert_eq!(
            (reply_ecs.source_prefix(), reply_ecs.scope_prefix()),
            (24, step["peer_scope"].as_u64().unwrap() as u8)
        );
    }

    thread::sleep(Duration::from_millis(
        inputs["wait_before_lookup_ms"].as_u64().unwrap(),
    ));
    client
        .send_to(
            &decode_hex(original[2]["query_hex"].as_str().unwrap()),
            listener,
        )
        .unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let response = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        response.metadata.id,
        inputs["first_id"].as_u64().unwrap() as u16 + 2
    );
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        response.answers[0].data,
        RData::A(A(if narrow_live {
            "192.0.2.24"
        } else {
            "192.0.2.16"
        }
        .parse()
        .unwrap()))
    );
    assert!((2..=4).contains(&response.answers[0].ttl));
    let Some(EdnsOption::Subnet(subnet)) = response
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("live scope reply omitted ECS")
    };
    assert_eq!(subnet.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
    assert_eq!(
        (subnet.source_prefix(), subnet.scope_prefix()),
        (24, if narrow_live { 24 } else { 16 })
    );
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    if narrow_live {
        let mut expired_broad =
            Message::from_vec(&decode_hex(original[1]["query_hex"].as_str().unwrap())).unwrap();
        expired_broad.metadata.id = inputs["first_id"].as_u64().unwrap() as u16 + 3;
        client
            .send_to(&expired_broad.to_vec().unwrap(), listener)
            .unwrap();
        let (size, origin) = peer.recv_from(&mut buffer).unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        let Some(EdnsOption::Subnet(subnet)) = upstream
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("expired broad retry omitted ECS")
        };
        assert_eq!(subnet.addr(), "198.51.101.0".parse::<IpAddr>().unwrap());
        assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
        let mut answer = Message::new(
            upstream.metadata.id,
            MessageType::Response,
            upstream.metadata.op_code,
        );
        answer.queries.clone_from(&upstream.queries);
        answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
        answer.metadata.recursion_available = true;
        answer.add_answer(Record::from_rdata(
            upstream.queries[0].name.clone(),
            90,
            RData::A(A("192.0.2.99".parse().unwrap())),
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(subnet.addr(), 24, 0)));
        answer.set_edns(edns);
        peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(response.metadata.id, expired_broad.metadata.id);
        assert_eq!(response.answers[0].data, answer.answers[0].data);
        assert_eq!(response.answers[0].ttl, 90);
        let Some(EdnsOption::Subnet(reply_ecs)) = response
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("expired broad client reply omitted ECS")
        };
        assert_eq!(reply_ecs.addr(), subnet.addr());
        assert_eq!(
            (reply_ecs.source_prefix(), reply_ecs.scope_prefix()),
            (24, 0)
        );
    }
    stop(&mut daemon);
}

#[test]
fn s05_forward_002_configured_tcp_route_overrides_default_udp_peer() {
    let scratch = Scratch::new();
    let config = scratch.0.join("tcp-forwarding.json");
    let default_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let routed_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    routed_tcp.set_nonblocking(true).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"tcp-view"},
        "forwarders": [{
            "name":"tcp-peer", "forwarderProtocol":"Tcp",
            "forwarderAddresses":[routed_tcp.local_addr().unwrap().to_string()],
            "dnssecValidation":false
        }],
        "groups": [{
            "name":"tcp-view",
            "forwardings":[{"domains":["routed-tcp.example"], "forwarders":["tcp-peer"]}]
        }]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(
        &config,
        Some(default_udp.local_addr().unwrap()),
        None,
        &["--forwarder-edns-padding"],
    );

    let mut query = Message::new(52000, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("routed-tcp.example.").unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    let mut stream = loop {
        match routed_tcp.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < until, "TCP route was not selected");
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("routed TCP accept: {error}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).unwrap();
    let mut frame = vec![0; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut frame).unwrap();
    assert_eq!(frame, query.to_vec().unwrap());
    let upstream = Message::from_vec(&frame).unwrap();
    assert_eq!(upstream.metadata.id, 52000);
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.92".parse().unwrap())),
    ));
    let answer_wire = answer.to_vec().unwrap();
    stream
        .write_all(&u16::try_from(answer_wire.len()).unwrap().to_be_bytes())
        .unwrap();
    stream.write_all(&answer_wire).unwrap();
    let mut buffer = [0; 4096];
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let cold = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(cold.metadata.id, 52000);
    assert_eq!(cold.answers[0].data, answer.answers[0].data);

    query.metadata.id = 52001;
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.id, 52001);
    assert_eq!(warm.answers[0].data, answer.answers[0].data);
    default_udp
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(matches!(
        default_udp.recv_from(&mut buffer),
        Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    assert!(matches!(
        routed_tcp.accept(),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
    ));

    query.metadata.id = 52002;
    query.queries.clear();
    query.add_query(Query::query(
        Name::from_ascii("unmatched.example.").unwrap(),
        RecordType::A,
    ));
    default_udp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, source) = default_udp.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..size], query.to_vec().unwrap());
    let fallback_query = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(fallback_query.metadata.id, 52002);
    let mut fallback_answer = Message::new(
        fallback_query.metadata.id,
        MessageType::Response,
        fallback_query.metadata.op_code,
    );
    fallback_answer.queries.clone_from(&fallback_query.queries);
    fallback_answer.add_answer(Record::from_rdata(
        fallback_query.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.93".parse().unwrap())),
    ));
    default_udp
        .send_to(&fallback_answer.to_vec().unwrap(), source)
        .unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let fallback = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(fallback.metadata.id, 52002);
    assert_eq!(fallback.answers[0].data, fallback_answer.answers[0].data);
    stop(&mut daemon);
}

#[test]
fn forwarding_config_rejects_unavailable_route_capabilities_before_readiness() {
    let scratch = Scratch::new();
    let config = scratch.0.join("invalid-forwarding.json");
    let cases = [
        (
            "validation",
            serde_json::json!([{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":["127.0.0.1:55301"],"dnssecValidation":true}]),
            "DNSSEC validation",
        ),
        (
            "tls",
            serde_json::json!([{"name":"peer","forwarderProtocol":"Tls","forwarderAddresses":["127.0.0.1:55301"],"dnssecValidation":false}]),
            "TLS route requires --forwarding-ca",
        ),
        (
            "doh2",
            serde_json::json!([{"name":"peer","forwarderProtocol":"Https","forwarderAddresses":["https://doh.example/dns-query (127.0.0.1)"],"dnssecValidation":false}]),
            "TLS route requires --forwarding-ca",
        ),
        (
            "too-many-targets",
            serde_json::json!([{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":(1..=65).map(|port| format!("127.0.0.1:{}", 55300 + port)).collect::<Vec<_>>(),"dnssecValidation":false}]),
            "exceeds 64 configured forward targets",
        ),
        (
            "hostname",
            serde_json::json!([{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":["resolver.example"],"dnssecValidation":false}]),
            "concrete IP peer",
        ),
        (
            "broadcast",
            serde_json::json!([{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":["255.255.255.255:53"],"dnssecValidation":false}]),
            "concrete unicast peer",
        ),
    ];
    for (name, forwarders, reason) in cases {
        let document = serde_json::json!({
            "networkGroupMap": {"127.0.0.1/32":"one"},
            "forwarders": forwarders,
            "groups": [{"name":"one","forwardings":[{"domains":["guard.example"],"forwarders":["peer"]}]}]
        });
        std::fs::write(&config, document.to_string()).unwrap();
        let mut child = Command::new(DAEMON)
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
                "--forwarding-config",
            ])
            .arg(&config)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{name} route unexpectedly published readiness");
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(!status.success(), "{name}");
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        assert!(stdout.is_empty(), "{name} announced readiness: {stdout}");
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(stderr.contains(reason), "{name}: {stderr}");
    }
}

#[test]
fn s05_forward_002_hostname_only_doh_deviation_rejects_before_readiness() {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-doh-hostname-reference.json"
    ))
    .unwrap();
    let trial = &reference["trials"][1];
    assert_eq!(trial["peer_request_count"], 1);
    let endpoint = trial["endpoint"].as_str().unwrap();
    assert_eq!(endpoint, "https://localhost:53054/dns-query");

    let scratch = Scratch::new();
    let ca = scratch.0.join("upstream-ca.pem");
    let config = scratch.0.join("forwarding.json");
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
        ),
    )
    .unwrap();
    std::fs::write(
        &config,
        serde_json::json!({
            "networkGroupMap": {"127.0.0.1/32":"one"},
            "forwarders": [{"name":"peer","forwarderProtocol":"Https","forwarderAddresses":[endpoint],"dnssecValidation":false}],
            "groups": [{"name":"one","forwardings":[{"domains":["doh-forward.lab.example.com"],"forwarders":["peer"]}]}]
        })
        .to_string(),
    )
    .unwrap();
    let mut child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
        ])
        .arg("--forwarding-ca")
        .arg(&ca)
        .arg("--forwarding-config")
        .arg(&config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("hostname-only DoH route unexpectedly published readiness");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(stdout.is_empty(), "daemon announced readiness: {stdout}");
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.contains("concrete IP peer"), "{stderr}");
}

#[test]
fn s05_forward_002_daemon_queries_every_peer_at_the_64_target_boundary() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-cap-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-cap-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    assert_eq!(expected["configured_targets"], 64);
    assert_eq!(expected["observed_peer_queries_before_reply"], 64);

    let peers = (0..64)
        .map(|_| UdpSocket::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()
        .unwrap();
    for peer in &peers {
        peer.set_nonblocking(true).unwrap();
    }
    let scratch = Scratch::new();
    let config = scratch.0.join("multi-cap.json");
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"boundary","forwarderProtocol":"Udp",
            "forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),
            "dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{
            "domains":[inputs["name"].as_str().unwrap()],"forwarders":["boundary"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(&config, None, None, &[]);
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client.set_nonblocking(true).unwrap();
    let name = Name::from_ascii(format!("{}.", inputs["name"].as_str().unwrap())).unwrap();
    let query = |id| {
        let mut message = Message::new(id, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name.clone(), RecordType::A));
        message.to_vec().unwrap()
    };
    let id = inputs["query_id"].as_u64().unwrap() as u16;
    client.send_to(&query(id), listener).unwrap();
    let mut observed = std::iter::repeat_with(|| None)
        .take(peers.len())
        .collect::<Vec<Option<(Message, SocketAddr)>>>();
    let mut packet = [0; 4096];
    let until = Instant::now() + Duration::from_secs(1);
    while observed.iter().any(Option::is_none) && Instant::now() < until {
        for (index, peer) in peers.iter().enumerate() {
            if observed[index].is_some() {
                continue;
            }
            match peer.recv_from(&mut packet) {
                Ok((size, source)) => {
                    let request = Message::from_vec(&packet[..size]).unwrap();
                    assert_eq!(
                        request.queries,
                        vec![Query::query(name.clone(), RecordType::A)]
                    );
                    observed[index] = Some((request, source));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("boundary peer {index} receive: {error}"),
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        observed.iter().filter(|query| query.is_some()).count(),
        64,
        "a permitted target did not receive a query before the first reply"
    );
    assert!(matches!(client.recv_from(&mut packet), Err(error)
        if error.kind() == std::io::ErrorKind::WouldBlock));
    let (winner_query, winner_source) = observed[0].as_ref().unwrap();
    let mut answer = Message::new(
        winner_query.metadata.id,
        MessageType::Response,
        winner_query.metadata.op_code,
    );
    answer.queries.clone_from(&winner_query.queries);
    answer.metadata.recursion_desired = winner_query.metadata.recursion_desired;
    answer.metadata.recursion_available = true;
    answer.add_answer(Record::from_rdata(
        name.clone(),
        expected["client_ttl"].as_u64().unwrap() as u32,
        RData::A(A(expected["client_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap())),
    ));
    peers[0]
        .send_to(&answer.to_vec().unwrap(), winner_source)
        .unwrap();
    let read_client = |expected_id| {
        let until = Instant::now() + Duration::from_secs(2);
        let mut reply_packet = [0; 4096];
        loop {
            match client.recv_from(&mut reply_packet) {
                Ok((size, _)) => {
                    let response = Message::from_vec(&reply_packet[..size]).unwrap();
                    assert_eq!(response.metadata.id, expected_id);
                    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
                    assert_eq!(response.answers.len(), 1);
                    assert_eq!(response.answers[0].data, answer.answers[0].data);
                    assert!(response.answers[0].ttl > 0 && response.answers[0].ttl <= 60);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until, "boundary client reply timed out");
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("boundary client receive: {error}"),
            }
        }
    };
    read_client(id);
    client.send_to(&query(id + 1), listener).unwrap();
    read_client(id + 1);
    thread::sleep(Duration::from_millis(50));
    for (index, peer) in peers.iter().enumerate() {
        assert!(
            matches!(peer.recv_from(&mut packet), Err(error)
            if error.kind() == std::io::ErrorKind::WouldBlock),
            "warm answer contacted boundary peer {index}"
        );
    }
    stop(&mut daemon);
}

#[test]
fn s05_forward_002_allows_65_rules_with_one_target_each() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let scratch = Scratch::new();
    let config = scratch.0.join("many-rules.json");
    let rules = (0..65)
        .map(|index| {
            serde_json::json!({
                "domains":[format!("rule-{index}.lab.example.com")],
                "forwarders":["one-peer"]
            })
        })
        .collect::<Vec<_>>();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"one"},
        "forwarders": [{"name":"one-peer","forwarderProtocol":"Udp",
            "forwarderAddresses":[peer.local_addr().unwrap().to_string()],
            "dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":rules}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start_with_options(&config, None, None, &[]);
    let mut query = Message::new(32202, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("rule-64.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let mut packet = [0; 4096];
    let (size, origin) = peer.recv_from(&mut packet).unwrap();
    let upstream = Message::from_vec(&packet[..size]).unwrap();
    assert_eq!(upstream.queries, query.queries);
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.metadata.recursion_desired = upstream.metadata.recursion_desired;
    answer.metadata.recursion_available = true;
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.64".parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), origin).unwrap();
    let (size, _) = client.recv_from(&mut packet).unwrap();
    let reply = Message::from_vec(&packet[..size]).unwrap();
    assert_eq!(reply.metadata.id, query.metadata.id);
    assert_eq!(reply.answers[0].data, answer.answers[0].data);
    stop(&mut daemon);
}

#[test]
fn multi_target_stale_mode_starts_with_route_cache() {
    let scratch = Scratch::new();
    let config = scratch.0.join("multi-stale.json");
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"one"},
        "forwarders": [{"name":"both","forwarderProtocol":"Udp","forwarderAddresses":["127.0.0.1:55301","127.0.0.1:55302"],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":["guard.example"],"forwarders":["both"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, _) = start_with_options(&config, None, None, &["--serve-stale-seconds", "20"]);
    stop(&mut daemon);
}

#[test]
fn s05_multi_stale_daemon_publishes_the_selected_refresh() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][1];
    let scratch = Scratch::new();
    let config = scratch.0.join("multi-stale.json");
    let peers = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    }
    let name = inputs["name"].as_str().unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"one"},
        "forwarders": [{"name":"both","forwarderProtocol":"Udp",
            "forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),
            "dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[name],"forwarders":["both"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) =
        start_with_options(&config, None, None, &["--serve-stale-seconds", "20"]);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buffer = [0; 4096];
    let query = |id| {
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii(format!("{name}.")).unwrap(),
            RecordType::A,
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        request.set_edns(edns);
        request.to_vec().unwrap()
    };
    let read_peers = || {
        peers
            .iter()
            .map(|peer| {
                let mut packet = [0; 4096];
                let (size, source) = peer.recv_from(&mut packet).unwrap();
                (Message::from_vec(&packet[..size]).unwrap(), source)
            })
            .collect::<Vec<_>>()
    };
    let respond = |index: usize, request: &Message, source: SocketAddr, address: &str, ttl| {
        let mut reply = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        reply.queries.clone_from(&request.queries);
        reply.add_answer(Record::from_rdata(
            request.queries[0].name.clone(),
            ttl,
            RData::A(A(address.parse().unwrap())),
        ));
        peers[index]
            .send_to(&reply.to_vec().unwrap(), source)
            .unwrap();
    };
    let first_id = inputs["first_id"].as_u64().unwrap() as u16;
    client.send_to(&query(first_id), listener).unwrap();
    let prime_peers = read_peers();
    respond(0, &prime_peers[0].0, prime_peers[0].1, "192.0.2.11", 1);
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let prime = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        prime.answers[0].data,
        RData::A(A("192.0.2.11".parse().unwrap()))
    );
    thread::sleep(Duration::from_millis(1300));

    client.send_to(&query(first_id + 1), listener).unwrap();
    let refresh_peers = read_peers();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let stale = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(stale.answers[0].data, prime.answers[0].data);
    assert_eq!(
        stale.answers[0].ttl,
        expected["stale_ttl"].as_u64().unwrap() as u32
    );
    assert_eq!(
        ede_details(&stale)[0].0,
        expected["stale_ede"].as_u64().unwrap() as u16
    );
    respond(
        1,
        &refresh_peers[1].0,
        refresh_peers[1].1,
        expected["warm_address"].as_str().unwrap(),
        expected["warm_ttl"].as_u64().unwrap() as u32,
    );
    thread::sleep(Duration::from_millis(100));
    client.send_to(&query(first_id + 2), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        warm.answers[0].data,
        RData::A(A(expected["warm_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    assert_eq!(
        warm.answers[0].ttl,
        expected["warm_ttl"].as_u64().unwrap() as u32
    );
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(matches!(peer.recv_from(&mut buffer), Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
    }
    stop(&mut daemon);
}

enum MultiStaleRefresh {
    EarlyFailure,
    Negative { winner: usize },
}

fn replay_multi_stale_daemon_transition(
    inputs: &serde_json::Value,
    expected: &serde_json::Value,
    refresh: MultiStaleRefresh,
) {
    assert_eq!(expected["prime_peer_queries"].as_u64(), Some(2));
    assert_eq!(expected["warm_peer_queries"].as_u64(), Some(0));
    match refresh {
        MultiStaleRefresh::EarlyFailure => {
            assert_eq!(expected["early_stale"].as_bool(), Some(true));
            assert_eq!(expected["failure_peer_queries"].as_u64(), Some(2));
        }
        MultiStaleRefresh::Negative { .. } => {
            assert_eq!(expected["stale_before_release"].as_bool(), Some(true));
            assert_eq!(expected["refresh_peer_queries"].as_u64(), Some(2));
        }
    }
    let scratch = Scratch::new();
    let config = scratch.0.join("multi-stale-transition.json");
    let peers = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    }
    let name = inputs["name"].as_str().unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"one"},
        "forwarders": [{"name":"both","forwarderProtocol":"Udp",
            "forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),
            "dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[name],"forwarders":["both"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let window = inputs["stale_window"].as_u64().unwrap().to_string();
    let (mut daemon, listener) =
        start_with_options(&config, None, None, &["--serve-stale-seconds", &window]);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let question = Query::query(Name::from_ascii(format!("{name}.")).unwrap(), RecordType::A);
    let query = |id| {
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(question.clone());
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        request.set_edns(edns);
        request.to_vec().unwrap()
    };
    let read_peers = || {
        peers
            .iter()
            .map(|peer| {
                let mut packet = [0; 4096];
                let (size, source) = peer.recv_from(&mut packet).unwrap();
                let request = Message::from_vec(&packet[..size]).unwrap();
                assert_eq!(request.queries.as_slice(), std::slice::from_ref(&question));
                (request, source)
            })
            .collect::<Vec<_>>()
    };
    let receive_client = || {
        let mut packet = [0; 4096];
        let (size, _) = client.recv_from(&mut packet).unwrap();
        Message::from_vec(&packet[..size]).unwrap()
    };
    let first_id = inputs["first_id"].as_u64().unwrap() as u16;
    client.send_to(&query(first_id), listener).unwrap();
    let prime_peers = read_peers();
    let mut prime = Message::new(
        prime_peers[0].0.metadata.id,
        MessageType::Response,
        prime_peers[0].0.metadata.op_code,
    );
    prime.queries.clone_from(&prime_peers[0].0.queries);
    prime.add_answer(Record::from_rdata(
        question.name().clone(),
        inputs["prime_ttl"].as_u64().unwrap() as u32,
        RData::A(A("192.0.2.11".parse().unwrap())),
    ));
    peers[0]
        .send_to(&prime.to_vec().unwrap(), prime_peers[0].1)
        .unwrap();
    let prime_reply = receive_client();
    assert_eq!(prime_reply.metadata.id, first_id);
    assert_eq!(prime_reply.answers[0].data, prime.answers[0].data);
    thread::sleep(Duration::from_millis(1300));

    client.send_to(&query(first_id + 1), listener).unwrap();
    let refresh_peers = read_peers();
    if matches!(refresh, MultiStaleRefresh::EarlyFailure) {
        for (peer, (request, source)) in peers.iter().zip(&refresh_peers) {
            let mut answer = Message::new(
                request.metadata.id,
                MessageType::Response,
                request.metadata.op_code,
            );
            answer.metadata.response_code = ResponseCode::ServFail;
            answer.queries.clone_from(&request.queries);
            peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
        }
    }
    let stale = receive_client();
    assert_eq!(stale.metadata.id, first_id + 1);
    assert_eq!(stale.answers[0].data, prime.answers[0].data);
    assert_eq!(
        stale.answers[0].ttl,
        expected["stale_ttl"].as_u64().unwrap() as u32
    );
    assert_eq!(
        ede_details(&stale)[0].0,
        expected["stale_ede"].as_u64().unwrap() as u16
    );

    if let MultiStaleRefresh::Negative { winner } = refresh {
        let (request, source) = &refresh_peers[winner];
        let mut answer = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        answer.metadata.response_code = ResponseCode::NXDomain;
        answer.queries.clone_from(&request.queries);
        let zone = inputs["negative_zone"].as_str().unwrap();
        answer.add_authority(Record::from_rdata(
            Name::from_ascii(format!("{zone}.")).unwrap(),
            inputs["refresh_ttl"].as_u64().unwrap() as u32,
            RData::SOA(SOA::new(
                Name::from_ascii(format!("ns.{zone}.")).unwrap(),
                Name::from_ascii(format!("hostmaster.{zone}.")).unwrap(),
                expected["warm_soa_serial"].as_u64().unwrap() as u32,
                60,
                60,
                600,
                inputs["refresh_ttl"].as_u64().unwrap() as u32,
            )),
        ));
        peers[winner]
            .send_to(&answer.to_vec().unwrap(), source)
            .unwrap();
        thread::sleep(Duration::from_millis(100));
    }

    client.send_to(&query(first_id + 2), listener).unwrap();
    let warm = receive_client();
    assert_eq!(warm.metadata.id, first_id + 2);
    match refresh {
        MultiStaleRefresh::EarlyFailure => {
            assert_eq!(warm.answers[0].data, prime.answers[0].data);
            assert_eq!(
                warm.answers[0].ttl,
                expected["warm_ttl"].as_u64().unwrap() as u32
            );
            assert_eq!(
                ede_details(&warm)[0].0,
                expected["warm_ede"].as_u64().unwrap() as u16
            );
        }
        MultiStaleRefresh::Negative { .. } => {
            assert_eq!(warm.metadata.response_code, ResponseCode::NXDomain);
            assert!(warm.answers.is_empty());
            assert_eq!(warm.authorities.len(), 1);
            assert_eq!(
                warm.authorities[0].ttl,
                expected["warm_soa_ttl"].as_u64().unwrap() as u32
            );
            assert!(matches!(&warm.authorities[0].data, RData::SOA(soa)
                if soa.serial == expected["warm_soa_serial"].as_u64().unwrap() as u32));
            assert!(ede_details(&warm).is_empty());
        }
    }
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut packet = [0; 4096];
        assert!(matches!(peer.recv_from(&mut packet), Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
    }
    stop(&mut daemon);
}

#[test]
fn s05_multi_stale_daemon_reuses_early_failure() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-failure-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-failure-reference.json"
    ))
    .unwrap();
    replay_multi_stale_daemon_transition(
        &inputs,
        &reference["trials"][0],
        MultiStaleRefresh::EarlyFailure,
    );
}

#[test]
fn s05_multi_stale_daemon_replaces_with_negative_from_either_peer() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-negative-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-negative-reference.json"
    ))
    .unwrap();
    for expected in reference["trials"].as_array().unwrap() {
        replay_multi_stale_daemon_transition(
            &inputs,
            expected,
            MultiStaleRefresh::Negative {
                winner: expected["refresh_winner"].as_u64().unwrap() as usize,
            },
        );
    }
}

#[test]
fn s05_multi_stale_daemon_keeps_two_private_views_isolated() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-views-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-views-reference.json"
    ))
    .unwrap();
    let name = inputs["name"].as_str().unwrap();
    let question = Query::query(Name::from_ascii(format!("{name}.")).unwrap(), RecordType::A);
    let first_id = inputs["first_id"].as_u64().unwrap() as u16;
    for trial in reference["trials"].as_array().unwrap() {
        let scratch = Scratch::new();
        let config = scratch.0.join("multi-stale-views.json");
        let peers = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        ];
        for peer in &peers {
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
        let document = serde_json::json!({
            "networkGroupMap": {"127.0.0.31/32":"one", "127.0.0.32/32":"one"},
            "forwarders": [{"name":"both","forwarderProtocol":"Udp",
                "forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),
                "dnssecValidation":false}],
            "groups": [{"name":"one","forwardings":[{"domains":[name],"forwarders":["both"]}]}]
        });
        std::fs::write(&config, document.to_string()).unwrap();
        let window = inputs["stale_window"].as_u64().unwrap().to_string();
        let (mut daemon, listener) =
            start_with_options(&config, None, None, &["--serve-stale-seconds", &window]);
        let clients = [
            UdpSocket::bind("127.0.0.31:0").unwrap(),
            UdpSocket::bind("127.0.0.32:0").unwrap(),
        ];
        for client in &clients {
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        let query = |id| {
            let mut request = Message::new(id, MessageType::Query, OpCode::Query);
            request.metadata.recursion_desired = true;
            request.add_query(question.clone());
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            request.set_edns(edns);
            request.to_vec().unwrap()
        };
        let read_peers = || {
            peers
                .iter()
                .map(|peer| {
                    let mut packet = [0; 4096];
                    let (size, source) = peer.recv_from(&mut packet).unwrap();
                    let request = Message::from_vec(&packet[..size]).unwrap();
                    assert_eq!(request.queries.as_slice(), std::slice::from_ref(&question));
                    (request, source)
                })
                .collect::<Vec<_>>()
        };
        let receive = |client: &UdpSocket| {
            let mut packet = [0; 4096];
            let (size, _) = client.recv_from(&mut packet).unwrap();
            Message::from_vec(&packet[..size]).unwrap()
        };
        let respond =
            |peer_index: usize, request: &Message, source: SocketAddr, address: &str, ttl| {
                let mut answer = Message::new(
                    request.metadata.id,
                    MessageType::Response,
                    request.metadata.op_code,
                );
                answer.queries.clone_from(&request.queries);
                answer.add_answer(Record::from_rdata(
                    question.name().clone(),
                    ttl,
                    RData::A(A(address.parse().unwrap())),
                ));
                peers[peer_index]
                    .send_to(&answer.to_vec().unwrap(), source)
                    .unwrap();
            };

        let views = trial["views"].as_array().unwrap();
        for (rank, expected) in views.iter().enumerate() {
            let view = expected["client_index"].as_u64().unwrap() as usize;
            let id = first_id + rank as u16 * 3;
            clients[view].send_to(&query(id), listener).unwrap();
            let requests = read_peers();
            assert_eq!(
                expected["prime_peer_queries"].as_u64(),
                Some(requests.len() as u64)
            );
            respond(
                view,
                &requests[view].0,
                requests[view].1,
                expected["prime_address"].as_str().unwrap(),
                inputs["prime_ttl"].as_u64().unwrap() as u32,
            );
            let prime = receive(&clients[view]);
            assert_eq!(prime.metadata.id, id);
            assert_eq!(
                prime.answers[0].ttl,
                inputs["prime_ttl"].as_u64().unwrap() as u32
            );
            assert_eq!(
                prime.answers[0].data,
                RData::A(A(expected["prime_address"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap()))
            );
        }
        thread::sleep(Duration::from_millis(1300));

        for (rank, expected) in views.iter().enumerate() {
            let view = expected["client_index"].as_u64().unwrap() as usize;
            let id = first_id + rank as u16 * 3 + 1;
            clients[view].send_to(&query(id), listener).unwrap();
            let requests = read_peers();
            assert_eq!(
                expected["refresh_peer_queries"].as_u64(),
                Some(requests.len() as u64)
            );
            let stale = receive(&clients[view]);
            assert_eq!(stale.metadata.id, id);
            assert_eq!(
                stale.answers[0].data,
                RData::A(A(expected["stale_address"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap()))
            );
            assert_eq!(
                stale.answers[0].ttl,
                expected["stale_ttl"].as_u64().unwrap() as u32
            );
            assert_eq!(
                ede_details(&stale)[0].0,
                expected["stale_ede"].as_u64().unwrap() as u16
            );
            respond(
                view,
                &requests[view].0,
                requests[view].1,
                expected["warm_address"].as_str().unwrap(),
                expected["warm_ttl"].as_u64().unwrap() as u32,
            );
            thread::sleep(Duration::from_millis(100));
            clients[view].send_to(&query(id + 1), listener).unwrap();
            let warm = receive(&clients[view]);
            assert_eq!(warm.metadata.id, id + 1);
            assert_eq!(
                warm.answers[0].data,
                RData::A(A(expected["warm_address"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap()))
            );
            assert_eq!(
                warm.answers[0].ttl,
                expected["warm_ttl"].as_u64().unwrap() as u32
            );
            assert!(ede_details(&warm).is_empty());
            for peer in &peers {
                peer.set_read_timeout(Some(Duration::from_millis(50)))
                    .unwrap();
                let mut packet = [0; 4096];
                assert!(matches!(peer.recv_from(&mut packet), Err(error)
                    if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            }
            assert_eq!(expected["warm_peer_queries"].as_u64(), Some(0));
        }
        stop(&mut daemon);
    }
}

#[test]
fn s05_multi_stale_daemon_keeps_refresh_after_sole_tcp_caller_disconnects() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-disconnect-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-disconnect-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    assert_eq!(expected["prime_peer_queries"].as_u64(), Some(2));
    assert_eq!(expected["refresh_peer_queries"].as_u64(), Some(2));
    assert_eq!(
        expected["worker_pending_after_client_timeout"].as_bool(),
        Some(true)
    );
    assert_eq!(expected["warm_peer_queries"].as_u64(), Some(0));
    let scratch = Scratch::new();
    let config = scratch.0.join("multi-stale-disconnect.json");
    let peers = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    }
    let name = inputs["name"].as_str().unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"one"},
        "forwarders": [{"name":"both","forwarderProtocol":"Udp",
            "forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),
            "dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[name],"forwarders":["both"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let stale_window = inputs["stale_window"].as_u64().unwrap().to_string();
    let request_timeout = inputs["client_timeout_ms"].as_u64().unwrap().to_string();
    let (mut daemon, listener) = start_with_options(
        &config,
        None,
        None,
        &[
            "--serve-stale-seconds",
            &stale_window,
            "--dns-request-timeout-ms",
            &request_timeout,
        ],
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let first_id = inputs["first_id"].as_u64().unwrap() as u16;
    let question = Query::query(Name::from_ascii(format!("{name}.")).unwrap(), RecordType::A);
    let query = |id| {
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(question.clone());
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        request.set_edns(edns);
        request.to_vec().unwrap()
    };
    let read_peers = || {
        peers
            .iter()
            .map(|peer| {
                let mut packet = [0; 4096];
                let (size, source) = peer.recv_from(&mut packet).unwrap();
                let request = Message::from_vec(&packet[..size]).unwrap();
                assert_eq!(request.queries.as_slice(), std::slice::from_ref(&question));
                (request, source)
            })
            .collect::<Vec<_>>()
    };
    let respond = |index: usize, request: &Message, source: SocketAddr, address: &str, ttl| {
        let mut answer = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        answer.queries.clone_from(&request.queries);
        answer.add_answer(Record::from_rdata(
            question.name().clone(),
            ttl,
            RData::A(A(address.parse().unwrap())),
        ));
        peers[index]
            .send_to(&answer.to_vec().unwrap(), source)
            .unwrap();
    };
    let receive = || {
        let mut packet = [0; 4096];
        let (size, _) = client.recv_from(&mut packet).unwrap();
        Message::from_vec(&packet[..size]).unwrap()
    };
    client.send_to(&query(first_id), listener).unwrap();
    let prime_peers = read_peers();
    respond(
        0,
        &prime_peers[0].0,
        prime_peers[0].1,
        expected["prime_address"].as_str().unwrap(),
        expected["prime_ttl"].as_u64().unwrap() as u32,
    );
    let prime = receive();
    assert_eq!(prime.metadata.id, first_id);
    assert_eq!(
        prime.answers[0].ttl,
        expected["prime_ttl"].as_u64().unwrap() as u32
    );
    assert_eq!(
        prime.answers[0].data,
        RData::A(A(expected["prime_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    thread::sleep(Duration::from_millis(1300));

    let refresh_wire = query(first_id + 1);
    let mut tcp = TcpStream::connect_timeout(&listener, Duration::from_secs(2)).unwrap();
    tcp.write_all(&u16::try_from(refresh_wire.len()).unwrap().to_be_bytes())
        .unwrap();
    tcp.write_all(&refresh_wire).unwrap();
    let refresh_peers = read_peers();
    tcp.shutdown(std::net::Shutdown::Both).unwrap();
    drop(tcp);
    thread::sleep(Duration::from_millis(
        inputs["disconnect_wait_ms"].as_u64().unwrap(),
    ));
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut packet = [0; 4096];
        assert!(matches!(peer.recv_from(&mut packet), Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
    }
    respond(
        1,
        &refresh_peers[1].0,
        refresh_peers[1].1,
        expected["warm_address"].as_str().unwrap(),
        expected["warm_ttl"].as_u64().unwrap() as u32,
    );
    thread::sleep(Duration::from_millis(100));
    client.send_to(&query(first_id + 2), listener).unwrap();
    let warm = receive();
    assert_eq!(warm.metadata.id, first_id + 2);
    assert_eq!(
        warm.answers[0].data,
        RData::A(A(expected["warm_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    assert_eq!(
        warm.answers[0].ttl,
        expected["warm_ttl"].as_u64().unwrap() as u32
    );
    assert!(ede_details(&warm).is_empty());
    for peer in &peers {
        let mut packet = [0; 4096];
        assert!(matches!(peer.recv_from(&mut packet), Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
    }
    stop(&mut daemon);
}

#[test]
fn s05_multi_stale_joined_udp_caller_survives_tcp_disconnect() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-joined-disconnect-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-stale-joined-disconnect-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    assert_eq!(expected["prime_peer_queries"].as_u64(), Some(2));
    assert_eq!(expected["refresh_peer_queries"].as_u64(), Some(2));
    assert_eq!(
        expected["joined_pending_before_close"].as_bool(),
        Some(true)
    );
    assert_eq!(expected["worker_pending_after_close"].as_bool(), Some(true));
    assert_eq!(expected["worker_pending_after_stale"].as_bool(), Some(true));
    assert_eq!(expected["extra_peer_queries_after_join"].as_u64(), Some(0));
    assert_eq!(expected["warm_peer_queries"].as_u64(), Some(0));
    let scratch = Scratch::new();
    let config = scratch.0.join("multi-stale-joined-disconnect.json");
    let peers = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    }
    let name = inputs["name"].as_str().unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"one"},
        "forwarders": [{"name":"both","forwarderProtocol":"Udp",
            "forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),
            "dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[name],"forwarders":["both"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let stale_window = inputs["stale_window"].as_u64().unwrap().to_string();
    let request_timeout = inputs["client_timeout_ms"].as_u64().unwrap().to_string();
    let (mut daemon, listener) = start_with_options(
        &config,
        None,
        None,
        &[
            "--serve-stale-seconds",
            &stale_window,
            "--dns-request-timeout-ms",
            &request_timeout,
        ],
    );
    let warm_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let joined_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    for client in [&warm_client, &joined_client] {
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let first_id = inputs["first_id"].as_u64().unwrap() as u16;
    let question = Query::query(Name::from_ascii(format!("{name}.")).unwrap(), RecordType::A);
    let query = |id| {
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(question.clone());
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        request.set_edns(edns);
        request.to_vec().unwrap()
    };
    let read_peers = || {
        peers
            .iter()
            .map(|peer| {
                let mut packet = [0; 4096];
                let (size, source) = peer.recv_from(&mut packet).unwrap();
                let request = Message::from_vec(&packet[..size]).unwrap();
                assert_eq!(request.queries.as_slice(), std::slice::from_ref(&question));
                (request, source)
            })
            .collect::<Vec<_>>()
    };
    let respond = |index: usize, request: &Message, source: SocketAddr, address: &str, ttl| {
        let mut answer = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        answer.queries.clone_from(&request.queries);
        answer.add_answer(Record::from_rdata(
            question.name().clone(),
            ttl,
            RData::A(A(address.parse().unwrap())),
        ));
        peers[index]
            .send_to(&answer.to_vec().unwrap(), source)
            .unwrap();
    };
    let receive = |client: &UdpSocket| {
        let mut packet = [0; 4096];
        let (size, _) = client.recv_from(&mut packet).unwrap();
        Message::from_vec(&packet[..size]).unwrap()
    };
    let no_peer_request = || {
        for peer in &peers {
            peer.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let mut packet = [0; 4096];
            assert!(matches!(peer.recv_from(&mut packet), Err(error)
                if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
        }
    };

    warm_client.send_to(&query(first_id), listener).unwrap();
    let prime_peers = read_peers();
    respond(
        0,
        &prime_peers[0].0,
        prime_peers[0].1,
        expected["stale_address"].as_str().unwrap(),
        inputs["prime_ttl"].as_u64().unwrap() as u32,
    );
    let prime = receive(&warm_client);
    assert_eq!(prime.metadata.id, first_id);
    assert_eq!(
        prime.answers[0].ttl,
        inputs["prime_ttl"].as_u64().unwrap() as u32
    );
    assert_eq!(
        prime.answers[0].data,
        RData::A(A(expected["stale_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    thread::sleep(Duration::from_millis(1300));

    let refresh_wire = query(first_id + 1);
    let mut tcp = TcpStream::connect_timeout(&listener, Duration::from_secs(2)).unwrap();
    tcp.write_all(&u16::try_from(refresh_wire.len()).unwrap().to_be_bytes())
        .unwrap();
    tcp.write_all(&refresh_wire).unwrap();
    let refresh_peers = read_peers();
    joined_client
        .send_to(&query(first_id + 2), listener)
        .unwrap();
    joined_client
        .set_read_timeout(Some(Duration::from_millis(
            inputs["join_delay_ms"].as_u64().unwrap(),
        )))
        .unwrap();
    let mut packet = [0; 4096];
    assert!(matches!(joined_client.recv_from(&mut packet), Err(error)
        if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
    joined_client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    tcp.shutdown(std::net::Shutdown::Both).unwrap();
    drop(tcp);
    thread::sleep(Duration::from_millis(
        inputs["disconnect_observation_ms"].as_u64().unwrap(),
    ));
    no_peer_request();
    let stale = receive(&joined_client);
    assert_eq!(stale.metadata.id, first_id + 2);
    assert_eq!(
        stale.answers[0].data,
        RData::A(A(expected["stale_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    assert_eq!(
        stale.answers[0].ttl,
        expected["stale_ttl"].as_u64().unwrap() as u32
    );
    let ede = ede_details(&stale);
    assert_eq!(ede.len(), 1);
    assert_eq!(ede[0].0, expected["stale_ede"].as_u64().unwrap() as u16);
    assert_eq!(ede[0].1, format!("{name} A IN"));
    no_peer_request();

    respond(
        1,
        &refresh_peers[1].0,
        refresh_peers[1].1,
        expected["warm_address"].as_str().unwrap(),
        expected["warm_ttl"].as_u64().unwrap() as u32,
    );
    thread::sleep(Duration::from_millis(100));
    warm_client.send_to(&query(first_id + 3), listener).unwrap();
    let warm = receive(&warm_client);
    assert_eq!(warm.metadata.id, first_id + 3);
    assert_eq!(
        warm.answers[0].data,
        RData::A(A(expected["warm_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    assert_eq!(
        warm.answers[0].ttl,
        expected["warm_ttl"].as_u64().unwrap() as u32
    );
    assert!(ede_details(&warm).is_empty());
    no_peer_request();
    stop(&mut daemon);
}

#[test]
fn s05_ecs_001_multi_peer_invalid_responses_are_bounded_and_recover() {
    let input: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-unsolicited-dot-inputs.json"
    ))
    .unwrap();
    let name = input["name"].as_str().unwrap();
    let alternate = format!("other.{name}");
    let first_id = u16::try_from(input["first_id"].as_u64().unwrap()).unwrap();
    let scratch = Scratch::new();
    let config = scratch.0.join("multi-invalid.json");
    let peers = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    }
    std::fs::write(
        &config,
        serde_json::json!({
            "networkGroupMap": {"127.0.0.0/8":"one"},
            "forwarders": [{"name":"both","forwarderProtocol":"Udp",
                "forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),
                "dnssecValidation":false}],
            "groups": [{"name":"one","forwardings":[{
                "domains":[name, alternate],"forwarders":["both"]}]}]
        })
        .to_string(),
    )
    .unwrap();
    let (mut daemon, listener) = start(&config, None);
    let clients = [
        UdpSocket::bind("127.0.0.31:0").unwrap(),
        UdpSocket::bind("127.0.0.32:0").unwrap(),
    ];
    for client in &clients {
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    let question = Query::query(Name::from_ascii(format!("{name}.")).unwrap(), RecordType::A);
    let query = |id| {
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(question.clone());
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        request.set_edns(edns);
        request
    };
    clients[0]
        .send_to(&query(first_id).to_vec().unwrap(), listener)
        .unwrap();
    let mut buffer = [0; 4096];
    for peer in &peers {
        let (size, source) = peer.recv_from(&mut buffer).unwrap();
        let outbound = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(outbound.queries, vec![question.clone()]);
        assert!(
            outbound
                .edns
                .as_ref()
                .is_none_or(|edns| { edns.options().get(EdnsCode::Subnet).is_none() })
        );
        let mut response = Message::new(
            outbound.metadata.id,
            MessageType::Response,
            outbound.metadata.op_code,
        );
        response.metadata.recursion_desired = outbound.metadata.recursion_desired;
        response.metadata.recursion_available = true;
        response.queries = outbound.queries;
        response.add_answer(Record::from_rdata(
            question.name.clone(),
            60,
            RData::A(A(input["scoped_answer"].as_str().unwrap().parse().unwrap())),
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                input["ecs_address"].as_str().unwrap().parse().unwrap(),
                input["ecs_source"].as_u64().unwrap() as u8,
                input["ecs_scope"].as_u64().unwrap() as u8,
            )));
        response.set_edns(edns);
        peer.send_to(&response.to_vec().unwrap(), source).unwrap();
    }
    let (size, _) = clients[0].recv_from(&mut buffer).unwrap();
    let cold = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(cold.metadata.response_code, ResponseCode::ServFail);
    assert!(cold.answers.is_empty());
    clients[1]
        .send_to(&query(first_id + 1).to_vec().unwrap(), listener)
        .unwrap();
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(matches!(
            peer.recv_from(&mut buffer),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));
    }
    let (size, _) = clients[1].recv_from(&mut buffer).unwrap();
    let warm_failure = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm_failure.metadata.response_code, ResponseCode::ServFail);
    assert!(warm_failure.answers.is_empty());

    let mut alternate_query = Message::new(first_id + 2, MessageType::Query, OpCode::Query);
    alternate_query.metadata.recursion_desired = true;
    alternate_query.add_query(Query::query(
        Name::from_ascii(format!("{alternate}.")).unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    alternate_query.set_edns(edns);
    clients[0]
        .send_to(&alternate_query.to_vec().unwrap(), listener)
        .unwrap();
    let alternate_requests = peers
        .iter()
        .map(|peer| {
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (size, source) = peer.recv_from(&mut buffer).unwrap();
            let outbound = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(outbound.queries, alternate_query.queries);
            (outbound, source)
        })
        .collect::<Vec<_>>();
    for (index, peer) in peers.iter().enumerate() {
        let (outbound, source) = &alternate_requests[index];
        let mut answer = Message::new(
            outbound.metadata.id,
            MessageType::Response,
            outbound.metadata.op_code,
        );
        answer.metadata.recursion_desired = outbound.metadata.recursion_desired;
        answer.metadata.recursion_available = true;
        answer.queries.clone_from(&outbound.queries);
        answer.add_answer(Record::from_rdata(
            outbound.queries[0].name.clone(),
            60,
            RData::A(A(input["plain_answer"].as_str().unwrap().parse().unwrap())),
        ));
        if index == 0 {
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    input["ecs_address"].as_str().unwrap().parse().unwrap(),
                    input["ecs_source"].as_u64().unwrap() as u8,
                    input["ecs_scope"].as_u64().unwrap() as u8,
                )));
            answer.set_edns(edns);
        }
        peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
        if index == 0 {
            clients[0]
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            assert!(matches!(
                clients[0].recv_from(&mut buffer),
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
            clients[0]
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
    }
    let (size, _) = clients[0].recv_from(&mut buffer).unwrap();
    let alternate_reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        alternate_reply.metadata.response_code,
        ResponseCode::NoError
    );
    assert_eq!(
        alternate_reply.answers[0].data,
        RData::A(A(input["plain_answer"].as_str().unwrap().parse().unwrap()))
    );
    alternate_query.metadata.id += 1;
    clients[1]
        .send_to(&alternate_query.to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = clients[1].recv_from(&mut buffer).unwrap();
    let alternate_warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(alternate_warm.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        alternate_warm.answers[0].data,
        alternate_reply.answers[0].data
    );
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(matches!(
            peer.recv_from(&mut buffer),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));
    }

    thread::sleep(Duration::from_millis(10_100));
    clients[1]
        .send_to(&query(first_id + 4).to_vec().unwrap(), listener)
        .unwrap();
    let requests = peers
        .iter()
        .map(|peer| {
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (size, source) = peer.recv_from(&mut buffer).unwrap();
            let outbound = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(outbound.queries, vec![question.clone()]);
            (outbound, source)
        })
        .collect::<Vec<_>>();
    let (outbound, source) = &requests[0];
    let mut answer = Message::new(
        outbound.metadata.id,
        MessageType::Response,
        outbound.metadata.op_code,
    );
    answer.metadata.recursion_desired = outbound.metadata.recursion_desired;
    answer.metadata.recursion_available = true;
    answer.queries.clone_from(&outbound.queries);
    answer.add_answer(Record::from_rdata(
        question.name.clone(),
        60,
        RData::A(A(input["plain_answer"].as_str().unwrap().parse().unwrap())),
    ));
    peers[0].send_to(&answer.to_vec().unwrap(), source).unwrap();
    let (size, _) = clients[1].recv_from(&mut buffer).unwrap();
    let recovered = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(recovered.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        recovered.answers[0].data,
        RData::A(A(input["plain_answer"].as_str().unwrap().parse().unwrap()))
    );
    clients[0]
        .send_to(&query(first_id + 5).to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = clients[0].recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.response_code, ResponseCode::NoError);
    assert_eq!(warm.answers[0].data, recovered.answers[0].data);
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(matches!(
            peer.recv_from(&mut buffer),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));
    }
    stop(&mut daemon);
}

#[test]
fn s05_forward_002_multi_target_first_success_and_held_failure_match_reference() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-target-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-target-reference.json"
    ))
    .unwrap();
    for (index, trial) in inputs["trials"].as_array().unwrap().iter().enumerate() {
        let expected = &reference["trials"][index];
        let first_fails = trial["first_fails"].as_bool().unwrap();
        let all_fail_ede = trial["all_fail_ede"].as_bool().unwrap_or(false);
        let first_reply = trial["fast_peer"].as_u64().unwrap() as usize;
        let winner = if first_fails { 1 } else { first_reply };
        assert_eq!(
            expected["winner"].as_u64(),
            (!all_fail_ede).then_some(winner as u64)
        );
        assert_eq!(expected["peer_count"].as_u64(), Some(2));
        let scratch = Scratch::new();
        let config = scratch.0.join("multi-forwarding.json");
        let peers = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        ];
        for peer in &peers {
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
        let document = serde_json::json!({
            "networkGroupMap": {"127.0.0.1/32":"one"},
            "forwarders": [{"name":"both","forwarderProtocol":"Udp","forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),"dnssecValidation":false}],
            "groups": [{"name":"one","forwardings":[{"domains":[inputs["name"].as_str().unwrap()],"forwarders":["both"]}]}]
        });
        std::fs::write(&config, document.to_string()).unwrap();
        let (mut daemon, listener) = start(&config, None);
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut query = Message::new(
            trial["query_id"].as_u64().unwrap() as u16,
            MessageType::Query,
            OpCode::Query,
        );
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii(format!("{}.", inputs["name"].as_str().unwrap())).unwrap(),
            RecordType::A,
        ));
        if all_fail_ede {
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            query.set_edns(edns);
        }
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
        let mut buffer = [0; 4096];
        let requests = peers
            .iter()
            .map(|peer| {
                let (size, source) = peer.recv_from(&mut buffer).unwrap();
                let observed = Message::from_vec(&buffer[..size]).unwrap();
                assert_eq!(observed.queries, query.queries);
                (observed, source)
            })
            .collect::<Vec<_>>();
        let reply = |peer_index: usize, code: ResponseCode| {
            let (request, source) = &requests[peer_index];
            let mut answer = Message::new(
                request.metadata.id,
                MessageType::Response,
                request.metadata.op_code,
            );
            answer.metadata.response_code = code;
            answer.queries.clone_from(&request.queries);
            if code == ResponseCode::NoError {
                answer.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    60,
                    RData::A(A(format!("192.0.2.{}", peer_index + 11).parse().unwrap())),
                ));
            }
            if all_fail_ede {
                let mut edns = Edns::new();
                edns.set_max_payload(1232);
                let mut data = (22u16 + peer_index as u16).to_be_bytes().to_vec();
                data.extend_from_slice(format!("peer-{peer_index}").as_bytes());
                edns.options_mut().insert(EdnsOption::Unknown(15, data));
                answer.set_edns(edns);
            }
            peers[peer_index]
                .send_to(&answer.to_vec().unwrap(), source)
                .unwrap();
        };
        if first_fails {
            reply(0, ResponseCode::ServFail);
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(matches!(
                client.recv_from(&mut buffer),
                Err(error)
                    if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            reply(
                1,
                if all_fail_ede {
                    ResponseCode::Refused
                } else {
                    ResponseCode::NoError
                },
            );
        } else {
            reply(first_reply, ResponseCode::NoError);
        }
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let cold = Message::from_vec(&buffer[..size]).unwrap();
        if all_fail_ede {
            assert_eq!(cold.metadata.response_code, ResponseCode::ServFail);
            assert!(cold.answers.is_empty());
            let ede = cold
                .edns
                .as_ref()
                .unwrap()
                .options()
                .as_ref()
                .iter()
                .filter_map(|(code, option)| match (code, option) {
                    (EdnsCode::Unknown(15), EdnsOption::Unknown(15, data)) if data.len() >= 2 => {
                        Some(
                            serde_json::json!({"code": u16::from_be_bytes([data[0], data[1]]),
                                                "text": std::str::from_utf8(&data[2..]).unwrap()}),
                        )
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            let expected_ede = expected["ede"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| {
                    let mut item = item.clone();
                    let mut text = item["text"].as_str().unwrap().to_owned();
                    for reference in inputs["peers"].as_array().unwrap() {
                        text = text.replace(reference.as_str().unwrap(), "upstream");
                    }
                    item["text"] = serde_json::Value::String(text);
                    item
                })
                .collect::<Vec<_>>();
            assert_eq!(ede, expected_ede);
            for item in &ede {
                for peer in &peers {
                    assert!(
                        !item["text"]
                            .as_str()
                            .unwrap()
                            .contains(&peer.local_addr().unwrap().to_string())
                    );
                }
            }
            stop(&mut daemon);
            continue;
        }
        assert_eq!(cold.metadata.response_code, ResponseCode::NoError);
        assert_eq!(cold.answers[0].ttl, 60);
        assert_eq!(
            cold.answers[0].data,
            RData::A(A(expected["client_address"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap()))
        );
        if !first_fails {
            reply(1 - winner, ResponseCode::NoError);
        }
        query.metadata.id += 1000;
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let warm = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(warm.metadata.id, query.metadata.id);
        assert_eq!(warm.answers[0].data, cold.answers[0].data);
        for peer in &peers {
            peer.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(matches!(
                peer.recv_from(&mut buffer),
                Err(error)
                    if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
        }
        stop(&mut daemon);
    }
}

#[test]
fn s05_sharing_001_multi_target_daemon_reuses_worker_after_first_client_timeout() {
    run_multi_target_daemon_sharing("127.0.0.1", false);
}

#[test]
fn s05_sharing_001_multi_target_daemon_separates_private_client_addresses() {
    run_multi_target_daemon_sharing("127.0.0.2", false);
}

#[test]
fn s05_sharing_001_multi_target_daemon_coalesces_normalized_edns_payloads() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-target-edns-sharing-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-multi-target-edns-sharing-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    assert_eq!(expected["pending_workers_at_first_reply"].as_u64(), Some(1));
    assert_eq!(
        expected["peer_requests_before_release"],
        serde_json::json!([1, 1])
    );
    let scratch = Scratch::new();
    let config = scratch.0.join("multi-edns-sharing.json");
    let peers = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }
    let name = inputs["name"].as_str().unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"one"},
        "forwarders": [{"name":"both","forwarderProtocol":"Udp",
            "forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),
            "dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[name],"forwarders":["both"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start(&config, None);
    let clients = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    for client in &clients {
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    let first_id = inputs["first_id"].as_u64().unwrap() as u16;
    let mut query = Message::new(first_id, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii(format!("{name}.")).unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(expected["client_payloads"][0].as_u64().unwrap() as u16);
    query.set_edns(edns);
    clients[0]
        .send_to(&query.to_vec().unwrap(), listener)
        .unwrap();
    let mut packet = [0; 4096];
    let observed = peers
        .iter()
        .map(|peer| {
            let (size, source) = peer.recv_from(&mut packet).unwrap();
            let request = Message::from_vec(&packet[..size]).unwrap();
            assert_eq!(request.queries, query.queries);
            assert_eq!(
                request.edns.as_ref().unwrap().max_payload(),
                expected["upstream_payload"].as_u64().unwrap() as u16
            );
            (request, source)
        })
        .collect::<Vec<_>>();
    thread::sleep(Duration::from_millis(
        inputs["join_delay_ms"].as_u64().unwrap(),
    ));
    query.metadata.id = first_id + 1;
    query
        .edns
        .as_mut()
        .unwrap()
        .set_max_payload(expected["client_payloads"][1].as_u64().unwrap() as u16);
    clients[1]
        .send_to(&query.to_vec().unwrap(), listener)
        .unwrap();
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(
            matches!(peer.recv_from(&mut packet), Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
            "different EDNS payload created an extra multi-target worker"
        );
    }
    let (size, _) = clients[0].recv_from(&mut packet).unwrap();
    let first_reply = Message::from_vec(&packet[..size]).unwrap();
    assert_eq!(first_reply.metadata.id, first_id);
    assert_eq!(first_reply.metadata.response_code, ResponseCode::ServFail);
    let first_ede = ede_details(&first_reply);
    assert_eq!(first_ede.len(), 1);
    assert_eq!(
        first_ede[0].0,
        expected["first"]["ede"].as_u64().unwrap() as u16
    );
    assert_eq!(
        first_reply.edns.as_ref().unwrap().max_payload(),
        expected["response_payloads"][0].as_u64().unwrap() as u16
    );
    let (request, source) = &observed[1];
    let mut answer = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    answer.queries.clone_from(&request.queries);
    answer.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["address"].as_str().unwrap().parse().unwrap())),
    ));
    peers[1].send_to(&answer.to_vec().unwrap(), source).unwrap();
    let (size, _) = clients[1].recv_from(&mut packet).unwrap();
    let second_reply = Message::from_vec(&packet[..size]).unwrap();
    assert_eq!(second_reply.metadata.id, first_id + 1);
    assert_eq!(second_reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        second_reply.answers[0].ttl,
        expected["second"]["ttl"].as_u64().unwrap() as u32
    );
    assert_eq!(
        second_reply.answers[0].data,
        RData::A(A(expected["second"]["address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    assert_eq!(
        second_reply.edns.as_ref().unwrap().max_payload(),
        expected["response_payloads"][1].as_u64().unwrap() as u16
    );
    for peer in &peers {
        assert!(matches!(peer.recv_from(&mut packet), Err(error)
            if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)));
    }
    stop(&mut daemon);
}

#[test]
fn s05_sharing_001_multi_target_daemon_mixed_case() {
    for client in ["127.0.0.1", "127.0.0.2"] {
        run_multi_target_daemon_sharing(client, true);
    }
}

fn run_multi_target_daemon_sharing(second_address: &str, mixed_case: bool) {
    let reference: serde_json::Value = serde_json::from_str(if mixed_case {
        include_str!("../../../evidence/s05/resolver-mixed-case-reference.json")
    } else {
        include_str!("../../../evidence/s05/resolver-multi-target-sharing-reference.json")
    })
    .unwrap();
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-mixed-case-inputs.json"
    ))
    .unwrap();
    let name = |index: usize| {
        if mixed_case {
            Name::from_ascii(format!(
                "{}.",
                inputs["question_names"][index].as_str().unwrap()
            ))
            .unwrap()
        } else {
            Name::from_ascii("sharing.lab.example.com.").unwrap()
        }
    };
    let expected = &reference["trials"][usize::from(second_address != "127.0.0.1")];
    let scratch = Scratch::new();
    let config = scratch.0.join("multi-sharing.json");
    let peers = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"one", "127.0.0.2/32":"one"},
        "forwarders": [{"name":"both","forwarderProtocol":"Udp","forwarderAddresses":peers.iter().map(|peer| peer.local_addr().unwrap().to_string()).collect::<Vec<_>>(),"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":[name(0).to_lowercase().to_ascii().trim_end_matches('.')],"forwarders":["both"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start(&config, None);
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = UdpSocket::bind(format!("{second_address}:0")).unwrap();
    for client in [&first, &second] {
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    let mut query = Message::new(47000, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(name(0), RecordType::A));
    query.set_edns(Edns::new());
    first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let mut buffer = [0; 4096];
    let mut observed = Vec::new();
    for peer in &peers {
        let (size, source) = peer.recv_from(&mut buffer).unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(upstream.queries, query.queries);
        assert!(upstream.queries[0].name.eq_case(&query.queries[0].name));
        observed.push(vec![(upstream, source)]);
    }
    thread::sleep(Duration::from_secs(1));
    query.queries[0].set_name(name(1));
    query.metadata.id = 47001;
    second.send_to(&query.to_vec().unwrap(), listener).unwrap();
    if second_address != "127.0.0.1" {
        for (index, peer) in peers.iter().enumerate() {
            let (size, source) = peer.recv_from(&mut buffer).unwrap();
            let upstream = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(upstream.queries, query.queries);
            assert!(upstream.queries[0].name.eq_case(&query.queries[0].name));
            observed[index].push((upstream, source));
        }
    }
    assert_eq!(
        observed[0].len() as u64,
        expected["peer_requests_before_release"][0]
            .as_u64()
            .unwrap()
    );
    assert_eq!(observed[1].len(), observed[0].len());
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let timed_out = Message::from_vec(&buffer[..size]).unwrap();
    assert!(timed_out.queries[0].name.eq_case(&name(0)));
    assert_eq!(timed_out.metadata.id, 47000);
    assert_eq!(timed_out.metadata.response_code, ResponseCode::ServFail);
    let Some(EdnsOption::Unknown(15, ede)) = timed_out
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
    else {
        panic!("multi-target client wait lost EDE");
    };
    let expected_ede = &expected["first"]["ede"][0];
    assert_eq!(
        u64::from(u16::from_be_bytes([ede[0], ede[1]])),
        expected_ede["code"]
    );
    assert_eq!(
        std::str::from_utf8(&ede[2..]).unwrap(),
        expected_ede["text"]
    );
    for peer in &peers {
        peer.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(matches!(
            peer.recv_from(&mut buffer),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));
    }
    for (upstream, source) in &observed[1] {
        let mut answer = Message::new(
            upstream.metadata.id,
            MessageType::Response,
            upstream.metadata.op_code,
        );
        answer.queries.clone_from(&upstream.queries);
        answer.add_answer(Record::from_rdata(
            upstream.queries[0].name.clone(),
            60,
            RData::A(A("192.0.2.12".parse().unwrap())),
        ));
        peers[1].send_to(&answer.to_vec().unwrap(), source).unwrap();
    }
    let (size, _) = second.recv_from(&mut buffer).unwrap();
    let survived = Message::from_vec(&buffer[..size]).unwrap();
    assert!(survived.queries[0].name.eq_case(&name(1)));
    assert_eq!(survived.metadata.id, 47001);
    assert_eq!(
        survived.answers[0].data,
        RData::A(A(expected["second"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    query.queries[0].set_name(name(2));
    if second_address == "127.0.0.1" {
        query.metadata.id = 47002;
        first.send_to(&query.to_vec().unwrap(), listener).unwrap();
    } else {
        query.metadata.id = 47002;
        second.send_to(&query.to_vec().unwrap(), listener).unwrap();
    }
    let (size, _) = if second_address == "127.0.0.1" {
        first.recv_from(&mut buffer).unwrap()
    } else {
        second.recv_from(&mut buffer).unwrap()
    };
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert!(warm.queries[0].name.eq_case(&name(2)));
    assert_eq!(warm.metadata.id, 47002);
    assert_eq!(warm.answers[0].data, survived.answers[0].data);
    for peer in &peers {
        assert!(matches!(
            peer.recv_from(&mut buffer),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));
    }
    stop(&mut daemon);
}

#[test]
fn s05_forward_002_named_tls_route_authenticates_and_keeps_warm_answer_private() {
    let scratch = Scratch::new();
    let ca = scratch.0.join("upstream-ca.pem");
    let config = scratch.0.join("forwarding.json");
    let pair = rcgen::generate_simple_self_signed(vec!["peer.lab.example.com".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
        ),
    )
    .unwrap();
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (observed_tx, observed_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            ready_tx.send(listener.local_addr().unwrap()).unwrap();
            serve_dot(
                listener,
                &identity,
                IngressLimits::default(),
                move |request| {
                    observed_tx.send(request.payload.clone()).unwrap();
                    let query = Message::from_vec(&request.payload).unwrap();
                    let mut answer = Message::new(
                        query.metadata.id,
                        MessageType::Response,
                        query.metadata.op_code,
                    );
                    answer.queries.clone_from(&query.queries);
                    answer.add_answer(Record::from_rdata(
                        query.queries[0].name.clone(),
                        60,
                        RData::A(A("192.0.2.44".parse().unwrap())),
                    ));
                    std::future::ready(Some(answer.to_vec().unwrap()))
                },
                async {
                    let _ = stop_rx.await;
                },
            )
            .await
            .unwrap();
        });
    });
    let peer: SocketAddr = ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let write_config = |name: &str| {
        let endpoint = format!("tls://{name}:{} ({peer})", peer.port());
        let document = serde_json::json!({
            "networkGroupMap": {"127.0.0.1/32":"one"},
            "forwarders": [{"name":"peer","forwarderProtocol":"Tls","forwarderAddresses":[endpoint],"dnssecValidation":false}],
            "groups": [{"name":"one","forwardings":[{"domains":["dot-route.example"],"forwarders":["peer"]}]}]
        });
        std::fs::write(&config, document.to_string()).unwrap();
    };
    write_config("peer.lab.example.com");
    let (mut daemon, listener) = start_with_ca(&config, None, Some(&ca));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buffer = [0; 4096];
    for id in [54001, 54002] {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii("dot-route.example.").unwrap(),
            RecordType::A,
        ));
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let answer = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(answer.metadata.id, id);
        assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            answer.answers[0].data,
            RData::A(A("192.0.2.44".parse().unwrap()))
        );
    }
    let upstream = observed_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(
        Message::from_vec(&upstream).unwrap().queries[0]
            .name
            .to_string(),
        "dot-route.example."
    );
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    stop(&mut daemon);

    write_config("wrong.lab.example.com");
    let (mut daemon, listener) = start_with_ca(&config, None, Some(&ca));
    let mut query = Message::new(54003, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("dot-route.example.").unwrap(),
        RecordType::A,
    ));
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let answer = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(answer.metadata.response_code, ResponseCode::ServFail);
    assert!(answer.edns.is_none());
    query.metadata.id = 54005;
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    query.set_edns(edns);
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let answer = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(answer.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(
        ede_details(&answer),
        vec![(23, "Upstream TLS certificate rejected".to_owned())]
    );
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    stop(&mut daemon);

    write_config("peer.lab.example.com");
    let other =
        rcgen::generate_simple_self_signed(vec!["peer.lab.example.com".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(other.cert.der().as_ref()),
        ),
    )
    .unwrap();
    let (mut daemon, listener) = start_with_ca(&config, None, Some(&ca));
    query.metadata.id = 54004;
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let answer = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(answer.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(
        ede_details(&answer),
        vec![(23, "Upstream TLS certificate rejected".to_owned())]
    );
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    stop(&mut daemon);
    stop_tx.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn s05_ecs_001_dot_rejects_unsolicited_peer_ecs_before_global_cache() {
    rejects_unsolicited_encrypted_peer_ecs(0);
}

#[test]
fn s05_ecs_001_doh2_rejects_unsolicited_peer_ecs_before_global_cache() {
    rejects_unsolicited_encrypted_peer_ecs(1);
}

#[test]
fn s05_ecs_001_doq_rejects_unsolicited_peer_ecs_before_global_cache() {
    rejects_unsolicited_encrypted_peer_ecs(2);
}

fn rejects_unsolicited_encrypted_peer_ecs(mode: u8) {
    let input: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-unsolicited-dot-inputs.json"
    ))
    .unwrap();
    let first_id = u16::try_from(input["first_id"].as_u64().unwrap()).unwrap();
    let reference: serde_json::Value = serde_json::from_str(match mode {
        0 => include_str!("../../../evidence/s05/resolver-ecs-unsolicited-dot-reference.json"),
        1 => include_str!("../../../evidence/s05/resolver-ecs-unsolicited-doh2-reference.json"),
        2 => include_str!("../../../evidence/s05/resolver-ecs-unsolicited-doq-reference.json"),
        _ => unreachable!(),
    })
    .unwrap();
    assert_eq!(
        reference["comparison"]["client_answers"][0],
        input["scoped_answer"]
    );
    assert_eq!(
        reference["comparison"]["peer_requests"],
        serde_json::json!([1, 0])
    );
    if mode == 1 {
        assert_eq!(reference["trial"]["http"][0]["version"], "HTTP/2");
        assert_eq!(reference["trial"]["http"][0]["path"], "/dns-query");
    } else if mode == 0 {
        assert_eq!(reference["trial"]["tls_handshakes"], 1);
        assert_eq!(
            reference["trial"]["tls_names"],
            serde_json::json!(["localhost"])
        );
    } else {
        assert_eq!(reference["trial"]["alpn"], "doq");
        assert_eq!(reference["trial"]["quic_connections"], 1);
    }

    let scratch = Scratch::new();
    let ca = scratch.0.join("upstream-ca.pem");
    let config = scratch.0.join("forwarding.json");
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
        ),
    )
    .unwrap();
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (observed_tx, observed_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let address = A(input["scoped_answer"].as_str().unwrap().parse().unwrap());
    let plain = A(input["plain_answer"].as_str().unwrap().parse().unwrap());
    let source = input["ecs_source"].as_u64().unwrap() as u8;
    let scope = input["ecs_scope"].as_u64().unwrap() as u8;
    let subnet = input["ecs_address"].as_str().unwrap().parse().unwrap();
    let name = input["name"].as_str().unwrap();
    let alternate = format!("other.{name}");
    let alternate_wire = Name::from_ascii(format!("{alternate}.")).unwrap();
    let original_attempts = Arc::new(AtomicU64::new(0));
    let peer = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = if mode == 2 {
                None
            } else {
                Some(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap())
            };
            let quic = if mode == 2 {
                Some(
                    QuicListener::bind(
                        "127.0.0.1:0".parse().unwrap(),
                        QuicProtocol::Doq,
                        &identity,
                        IngressLimits::default(),
                    )
                    .unwrap(),
                )
            } else {
                None
            };
            ready_tx
                .send(if let Some(listener) = &listener {
                    listener.local_addr().unwrap()
                } else {
                    quic.as_ref().unwrap().local_addr().unwrap()
                })
                .unwrap();
            let handler = move |request: tdns_transport::ClientRequest| {
                observed_tx.send(request.payload.clone()).unwrap();
                let query = Message::from_vec(&request.payload).unwrap();
                let scoped = query.queries[0].name != alternate_wire
                    && original_attempts.fetch_add(1, Ordering::SeqCst) == 0;
                let mut answer = Message::new(
                    query.metadata.id,
                    MessageType::Response,
                    query.metadata.op_code,
                );
                answer.metadata.recursion_desired = query.metadata.recursion_desired;
                answer.metadata.recursion_available = true;
                answer.queries.clone_from(&query.queries);
                answer.add_answer(Record::from_rdata(
                    query.queries[0].name.clone(),
                    60,
                    RData::A(if scoped { address } else { plain }),
                ));
                if scoped {
                    let mut edns = Edns::new();
                    edns.set_max_payload(1232);
                    edns.options_mut()
                        .insert(EdnsOption::Subnet(ClientSubnet::new(subnet, source, scope)));
                    answer.set_edns(edns);
                }
                std::future::ready(Some(answer.to_vec().unwrap()))
            };
            let shutdown = async {
                let _ = stop_rx.await;
            };
            if mode == 2 {
                quic.unwrap().serve(handler, shutdown).await.unwrap();
            } else if mode == 1 {
                serve_doh2(
                    listener.unwrap(),
                    &identity,
                    IngressLimits::default(),
                    handler,
                    shutdown,
                )
                .await
                .unwrap();
            } else {
                serve_dot(
                    listener.unwrap(),
                    &identity,
                    IngressLimits::default(),
                    handler,
                    shutdown,
                )
                .await
                .unwrap();
            }
        });
    });
    let peer_address: SocketAddr = ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let endpoint = if mode == 1 {
        format!(
            "https://localhost:{}/dns-query ({peer_address})",
            peer_address.port()
        )
    } else if mode == 2 {
        format!("quic://localhost:{} ({peer_address})", peer_address.port())
    } else {
        format!("tls://localhost:{} ({peer_address})", peer_address.port())
    };
    std::fs::write(
        &config,
        serde_json::json!({
            "networkGroupMap": {"127.0.0.0/8":"one"},
            "forwarders": [{"name":"peer","forwarderProtocol":match mode { 1 => "Https", 2 => "Quic", _ => "Tls" },
                "forwarderAddresses":[endpoint],"dnssecValidation":false}],
            "groups": [{"name":"one","forwardings":[{
                "domains":[name, alternate],"forwarders":["peer"]}]}]
        })
        .to_string(),
    )
    .unwrap();
    let (mut daemon, listener) = start_with_ca(&config, None, Some(&ca));
    let first = UdpSocket::bind("127.0.0.31:0").unwrap();
    let second = UdpSocket::bind("127.0.0.32:0").unwrap();
    for client in [&first, &second] {
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    let question = Query::query(Name::from_ascii(format!("{name}.")).unwrap(), RecordType::A);
    for (index, client) in [&first, &second].into_iter().enumerate() {
        let id = first_id.checked_add(index as u16).unwrap();
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(question.clone());
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        query.set_edns(edns);
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
        let mut buffer = [0; 4096];
        let (size, source) = client.recv_from(&mut buffer).unwrap();
        assert_eq!(source, listener);
        let response = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(response.metadata.id, id);
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert!(response.answers.is_empty());
        assert!(
            response
                .edns
                .as_ref()
                .is_none_or(|edns| { edns.options().get(EdnsCode::Subnet).is_none() })
        );
        if index == 0 {
            let wire = observed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let outbound = Message::from_vec(&wire).unwrap();
            assert_eq!(outbound.queries, vec![question.clone()]);
            assert!(
                outbound
                    .edns
                    .as_ref()
                    .is_none_or(|edns| { edns.options().get(EdnsCode::Subnet).is_none() })
            );
        }
    }
    let extra = observed_rx.recv_timeout(Duration::from_millis(100));
    assert!(
        matches!(extra, Err(mpsc::RecvTimeoutError::Timeout)),
        "{extra:?}"
    );
    let mut valid = Message::new(first_id + 2, MessageType::Query, OpCode::Query);
    valid.metadata.recursion_desired = true;
    valid.add_query(Query::query(
        Name::from_ascii(format!("other.{name}.")).unwrap(),
        RecordType::A,
    ));
    first.send_to(&valid.to_vec().unwrap(), listener).unwrap();
    let mut buffer = [0; 4096];
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers[0].data, RData::A(plain));
    let forwarded =
        Message::from_vec(&observed_rx.recv_timeout(Duration::from_secs(2)).unwrap()).unwrap();
    assert_eq!(forwarded.queries, valid.queries);
    valid.metadata.id += 1;
    second.send_to(&valid.to_vec().unwrap(), listener).unwrap();
    let (size, _) = second.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.response_code, ResponseCode::NoError);
    assert_eq!(warm.answers[0].data, RData::A(plain));
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    thread::sleep(Duration::from_millis(10_100));
    let mut recovered = Message::new(first_id + 4, MessageType::Query, OpCode::Query);
    recovered.metadata.recursion_desired = true;
    recovered.add_query(question);
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    recovered.set_edns(edns);
    second
        .send_to(&recovered.to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = second.recv_from(&mut buffer).unwrap();
    let recovered_reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        recovered_reply.metadata.response_code,
        ResponseCode::NoError
    );
    assert_eq!(recovered_reply.answers[0].data, RData::A(plain));
    let forwarded =
        Message::from_vec(&observed_rx.recv_timeout(Duration::from_secs(2)).unwrap()).unwrap();
    assert_eq!(forwarded.queries, recovered.queries);
    recovered.metadata.id += 1;
    first
        .send_to(&recovered.to_vec().unwrap(), listener)
        .unwrap();
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.response_code, ResponseCode::NoError);
    assert_eq!(warm.answers[0].data, RData::A(plain));
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    stop(&mut daemon);
    stop_tx.send(()).unwrap();
    peer.join().unwrap();
}

#[test]
fn s05_forward_002_dot_replays_pinned_reference() {
    let input: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-dot-forwarding-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-dot-forwarding-reference.json"
    ))
    .unwrap();
    let name = input["name"].as_str().unwrap();
    let scratch = Scratch::new();
    let ca = scratch.0.join("upstream-ca.pem");
    let config = scratch.0.join("forwarding.json");
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref())
        ),
    )
    .unwrap();
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (observed_tx, observed_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            ready_tx.send(listener.local_addr().unwrap()).unwrap();
            serve_dot(
                listener,
                &identity,
                IngressLimits::default(),
                move |request| {
                    observed_tx.send(request.payload.clone()).unwrap();
                    let query = Message::from_vec(&request.payload).unwrap();
                    let mut answer = Message::new(
                        query.metadata.id,
                        MessageType::Response,
                        query.metadata.op_code,
                    );
                    answer.queries.clone_from(&query.queries);
                    answer.metadata.recursion_desired = query.metadata.recursion_desired;
                    answer.metadata.recursion_available = true;
                    answer.add_answer(Record::from_rdata(
                        query.queries[0].name.clone(),
                        60,
                        RData::A(A("192.0.2.45".parse().unwrap())),
                    ));
                    std::future::ready(Some(answer.to_vec().unwrap()))
                },
                async {
                    let _ = stop_rx.await;
                },
            )
            .await
            .unwrap();
        });
    });
    let peer: SocketAddr = ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let write_config = |host: &str| {
        let endpoint = format!("tls://{host}:{} ({peer})", peer.port());
        std::fs::write(
            &config,
            serde_json::json!({
                "networkGroupMap": {"127.0.0.31/32":"one"},
                "forwarders": [{"name":"peer","forwarderProtocol":"Tls","forwarderAddresses":[endpoint],"dnssecValidation":false}],
                "groups": [{"name":"one","forwardings":[{"domains":[name],"forwarders":["peer"]}]}]
            })
            .to_string(),
        )
        .unwrap();
    };
    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buffer = [0; 4096];
    for (index, host) in [(0, "localhost"), (1, "wrong.localhost")] {
        let trial = &reference["trials"][index];
        assert_eq!(trial["scenario"], input["trials"][index]["scenario"]);
        write_config(host);
        let (mut daemon, listener) = start_with_ca(&config, None, Some(&ca));
        let mut query = Message::new(0, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii(format!("{name}.")).unwrap(),
            RecordType::A,
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        query.set_edns(edns);
        for expected in trial["replies"].as_array().unwrap() {
            query.metadata.id = expected["id"].as_u64().unwrap() as u16;
            client.send_to(&query.to_vec().unwrap(), listener).unwrap();
            let (size, _) = client.recv_from(&mut buffer).unwrap();
            let reply = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(reply.metadata.id, query.metadata.id);
            assert_eq!(reply.queries, query.queries);
            assert_eq!(
                u16::from(reply.metadata.response_code),
                expected["rcode"].as_u64().unwrap() as u16
            );
            assert_eq!(
                reply.metadata.authentic_data,
                expected["ad"].as_bool().unwrap()
            );
            assert_eq!(
                reply.metadata.checking_disabled,
                expected["cd"].as_bool().unwrap()
            );
            assert_eq!(
                reply.metadata.recursion_available,
                expected["ra"].as_bool().unwrap()
            );
            if index == 0 {
                assert_eq!(reply.answers.len(), 1);
                assert_eq!(
                    reply.answers[0].data,
                    RData::A(A("192.0.2.45".parse().unwrap()))
                );
                assert_eq!(
                    reply.answers[0].ttl,
                    expected["ttl"].as_u64().unwrap() as u32
                );
                assert!(ede_details(&reply).is_empty());
                let hex = expected["wire_hex"].as_str().unwrap();
                let pinned_wire: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
                    .collect();
                assert_eq!(&buffer[..size], pinned_wire);
            } else {
                assert!(reply.answers.is_empty());
                assert_eq!(
                    expected["ede"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|item| item["code"].as_u64().unwrap())
                        .collect::<Vec<_>>(),
                    vec![0, 13]
                );
                assert_eq!(
                    ede_details(&reply),
                    vec![(23, "Upstream TLS certificate rejected".to_owned())]
                );
            }
        }
        if index == 0 {
            let upstream = observed_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            let upstream = Message::from_vec(&upstream).unwrap();
            assert_eq!(upstream.queries, query.queries);
            assert!(upstream.metadata.recursion_desired);
            assert_eq!(upstream.edns.as_ref().map(Edns::max_payload), Some(1232));
            assert_eq!(trial["peer_request_count"], 1);
        } else {
            assert_eq!(trial["peer_request_count"], 0);
        }
        assert!(matches!(
            observed_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        stop(&mut daemon);
    }
    stop_tx.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn s05_forward_002_http2_and_wrong_name_replay_pinned_reference() {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-doh-forwarding-reference.json"
    ))
    .unwrap();
    assert_eq!(reference["trials"][0]["scenario"], "http2-valid");
    assert_eq!(reference["trials"][2]["scenario"], "wrong-name");
    let scratch = Scratch::new();
    let ca = scratch.0.join("upstream-ca.pem");
    let config = scratch.0.join("forwarding.json");
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
        ),
    )
    .unwrap();
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (observed_tx, observed_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            ready_tx.send(listener.local_addr().unwrap()).unwrap();
            serve_doh2(
                listener,
                &identity,
                IngressLimits::default(),
                move |request| {
                    observed_tx.send(request.payload.clone()).unwrap();
                    let query = Message::from_vec(&request.payload).unwrap();
                    let mut answer = Message::new(
                        query.metadata.id,
                        MessageType::Response,
                        query.metadata.op_code,
                    );
                    answer.queries.clone_from(&query.queries);
                    answer.metadata.recursion_desired = query.metadata.recursion_desired;
                    answer.metadata.recursion_available = true;
                    answer.add_answer(Record::from_rdata(
                        query.queries[0].name.clone(),
                        60,
                        RData::A(A("192.0.2.45".parse().unwrap())),
                    ));
                    std::future::ready(Some(answer.to_vec().unwrap()))
                },
                async {
                    let _ = stop_rx.await;
                },
            )
            .await
            .unwrap();
        });
    });
    let peer: SocketAddr = ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let write_config = |name: &str| {
        let endpoint = format!("https://{name}:{}/dns-query ({peer})", peer.port());
        let document = serde_json::json!({
            "networkGroupMap": {"127.0.0.1/32":"one"},
            "forwarders": [{"name":"peer","forwarderProtocol":"Https","forwarderAddresses":[endpoint],"dnssecValidation":false}],
            "groups": [{"name":"one","forwardings":[{"domains":["doh-forward.lab.example.com"],"forwarders":["peer"]}]}]
        });
        std::fs::write(&config, document.to_string()).unwrap();
    };
    write_config("localhost");
    let (mut daemon, listener) = start_with_ca(&config, None, Some(&ca));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buffer = [0; 4096];
    let mut query = Message::new(32200, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    query.set_edns(edns);
    query.add_query(Query::query(
        Name::from_ascii("doh-forward.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    for (index, expected) in reference["trials"][0]["replies"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let id = 32200 + index as u16;
        query.metadata.id = id;
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let reply = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(reply.metadata.id, id);
        assert_eq!(reply.metadata.id, expected["id"].as_u64().unwrap() as u16);
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            reply.metadata.authentic_data,
            expected["ad"].as_bool().unwrap()
        );
        assert_eq!(
            reply.metadata.checking_disabled,
            expected["cd"].as_bool().unwrap()
        );
        assert_eq!(
            reply.metadata.recursion_available,
            expected["ra"].as_bool().unwrap()
        );
        assert_eq!(
            reply.answers[0].data,
            RData::A(A("192.0.2.45".parse().unwrap()))
        );
    }
    let upstream = observed_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(
        Message::from_vec(&upstream).unwrap().queries[0]
            .name
            .to_string(),
        "doh-forward.lab.example.com."
    );
    assert_eq!(Message::from_vec(&upstream).unwrap().metadata.id, 0);
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    stop(&mut daemon);

    write_config("wrong.localhost");
    let (mut daemon, listener) = start_with_ca(&config, None, Some(&ca));
    for expected in reference["trials"][2]["replies"].as_array().unwrap() {
        query.metadata.id = expected["id"].as_u64().unwrap() as u16;
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let reply = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(reply.metadata.id, query.metadata.id);
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(
            reply.metadata.authentic_data,
            expected["ad"].as_bool().unwrap()
        );
        assert_eq!(
            reply.metadata.checking_disabled,
            expected["cd"].as_bool().unwrap()
        );
        assert_eq!(
            reply.metadata.recursion_available,
            expected["ra"].as_bool().unwrap()
        );
        assert!(reply.answers.is_empty());
        assert_eq!(
            expected["ede"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["code"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            vec![0, 13]
        );
        assert_eq!(
            ede_details(&reply),
            vec![(23, "Upstream TLS certificate rejected".to_owned())]
        );
    }
    let mut plain = Message::new(32214, MessageType::Query, OpCode::Query);
    plain.metadata.recursion_desired = true;
    plain.queries.clone_from(&query.queries);
    client.send_to(&plain.to_vec().unwrap(), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let reply = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(reply.edns.is_none());
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    stop(&mut daemon);
    stop_tx.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn s05_forward_003_doh_reuse_daemon_reuses_only_within_the_same_view() {
    check_encrypted_reuse(false);
}

#[test]
fn s05_forward_005_doq_reuse_daemon_reuses_only_within_the_same_view() {
    check_encrypted_reuse(true);
}

fn check_encrypted_reuse(doq: bool) {
    let scratch = Scratch::new();
    let ca = scratch.0.join("upstream-ca.pem");
    let config = scratch.0.join("forwarding.json");
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
        ),
    )
    .unwrap();
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-doq-reuse-reference.json"
    ))
    .unwrap();
    let rows = reference["trial"]["rows"].as_array().unwrap().clone();
    let peer_rows = rows.clone();
    let from_hex = |value: &serde_json::Value| {
        let wire = value.as_str().unwrap();
        (0..wire.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&wire[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let (ready_tx, ready_rx) = mpsc::channel();
    let (observed_tx, observed_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let handler = move |request: tdns_transport::ClientRequest| {
                    let query = Message::from_vec(&request.payload).unwrap();
                    assert_eq!(query.metadata.id, 0);
                    observed_tx
                        .send((request.ingress.peer, query.queries[0].name.to_string()))
                        .unwrap();
                    if doq {
                        for row in &peer_rows[..2] {
                            let peer = &row["peers"][0];
                            if request.payload.as_slice() == from_hex(&peer["query_hex"]).as_slice()
                            {
                                return std::future::ready(Some(from_hex(&peer["response_hex"])));
                            }
                        }
                    }
                    let mut answer = Message::new(0, MessageType::Response, query.metadata.op_code);
                    answer.queries.clone_from(&query.queries);
                    answer.add_answer(Record::from_rdata(
                        query.queries[0].name.clone(),
                        60,
                        RData::A(A::new(192, 0, 2, 45)),
                    ));
                    std::future::ready(Some(answer.to_vec().unwrap()))
                };
                let shutdown = async {
                    let _ = stop_rx.await;
                };
                if doq {
                    let listener = QuicListener::bind(
                        "127.0.0.1:0".parse().unwrap(),
                        QuicProtocol::Doq,
                        &identity,
                        IngressLimits::default(),
                    )
                    .unwrap();
                    ready_tx.send(listener.local_addr().unwrap()).unwrap();
                    listener.serve(handler, shutdown).await.unwrap();
                } else {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    ready_tx.send(listener.local_addr().unwrap()).unwrap();
                    serve_doh2(
                        listener,
                        &identity,
                        IngressLimits::default(),
                        handler,
                        shutdown,
                    )
                    .await
                    .unwrap();
                }
            });
    });
    let peer = ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let names = [
        "reuse-a.lab.example.com",
        "reuse-b.lab.example.com",
        "reuse-c.lab.example.com",
    ];
    let (protocol, endpoint, flag) = if doq {
        (
            "Quic",
            format!("quic://localhost:{} ({peer})", peer.port()),
            "--forwarder-doq-reuse",
        )
    } else {
        (
            "Https",
            format!("https://localhost:{}/dns-query ({peer})", peer.port()),
            "--forwarder-doh-reuse",
        )
    };
    std::fs::write(
        &config,
        serde_json::json!({
            "networkGroupMap": {"127.0.0.1/32":"one", "127.0.0.2/32":"two"},
            "forwarders": [{"name":"peer","forwarderProtocol":protocol,"dnssecValidation":false,
                "forwarderAddresses":[endpoint]}],
            "groups": [
                {"name":"one","forwardings":[{"domains":names,"forwarders":["peer"]}]},
                {"name":"two","forwardings":[{"domains":names,"forwarders":["peer"]}]},
            ]
        })
        .to_string(),
    )
    .unwrap();
    let clients = ["127.0.0.1:0", "127.0.0.2:0"].map(|address| {
        let client = UdpSocket::bind(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
    });
    if doq {
        let (mut daemon, listener) = start_with_options(&config, None, Some(&ca), &[flag]);
        let mut sources = Vec::new();
        for row in &rows {
            clients[0]
                .send_to(&from_hex(&row["query_hex"]), listener)
                .unwrap();
            let mut buffer = [0; 512];
            let (n, from) = clients[0].recv_from(&mut buffer).unwrap();
            assert_eq!(from, listener);
            assert_eq!(&buffer[..n], from_hex(&row["response_hex"]));
            if row["peer_requests"] == 1 {
                sources.push(observed_rx.recv_timeout(Duration::from_secs(1)).unwrap().0);
            }
        }
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0], sources[1]);
        assert!(matches!(
            observed_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        stop(&mut daemon);
    }
    for (reuse, flags) in [(false, &[][..]), (true, &[flag][..])] {
        let (mut daemon, listener) = start_with_options(&config, None, Some(&ca), flags);
        let mut connections = Vec::new();
        for (index, (client, name)) in [
            (0, names[0]),
            (0, names[1]),
            (1, names[1]),
            (0, names[2]),
            (0, names[2]),
        ]
        .into_iter()
        .enumerate()
        {
            let id = 32300 + index as u16;
            let mut query = Message::new(id, MessageType::Query, OpCode::Query);
            query.metadata.recursion_desired = true;
            query.add_query(Query::query(
                Name::from_ascii(format!("{name}.")).unwrap(),
                RecordType::A,
            ));
            let client = &clients[client];
            client.send_to(&query.to_vec().unwrap(), listener).unwrap();
            let mut buffer = [0; 512];
            let (size, from) = client.recv_from(&mut buffer).unwrap();
            assert_eq!(from, listener);
            let reply = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(reply.metadata.id, id);
            assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
            assert_eq!(reply.queries, query.queries);
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, 45)));
            if index < 4 {
                let (connection, observed) =
                    observed_rx.recv_timeout(Duration::from_secs(1)).unwrap();
                assert_eq!(observed, format!("{name}."));
                connections.push(connection);
            }
        }
        let distinct = connections
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        assert_eq!(distinct, if reuse { 2 } else { 4 });
        let [first, second, other_view, third] = connections.try_into().unwrap();
        assert_ne!(first, other_view);
        assert_eq!(first == second, reuse);
        assert_eq!(first == third, reuse);
        assert!(matches!(
            observed_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        stop(&mut daemon);
    }
    stop_tx.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn s05_forward_004_padding_stays_on_the_encrypted_upstream_hop() {
    let scratch = Scratch::new();
    let ca = scratch.0.join("upstream-ca.pem");
    let config = scratch.0.join("forwarding.json");
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
        ),
    )
    .unwrap();
    let identity = Arc::new(
        TlsIdentity::from_der(
            vec![pair.cert.der().clone()],
            PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
        )
        .unwrap(),
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for (protocol, scheme, path, domain) in [
        ("Tls", "tls", "", "dot-forward.lab.example.com"),
        (
            "Https",
            "https",
            "/dns-query",
            "doh-forward.lab.example.com",
        ),
    ] {
        let name = Name::from_ascii(format!("{domain}.")).unwrap();
        let rr = Record::from_rdata(name.clone(), 60, RData::A(A::new(192, 0, 2, 45)));
        for enabled in [false, true] {
            let identity = Arc::clone(&identity);
            let peer_rr = rr.clone();
            let (ready_tx, ready_rx) = mpsc::channel();
            let (seen_tx, seen_rx) = mpsc::channel();
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let server = thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                        ready_tx.send(listener.local_addr().unwrap()).unwrap();
                        let reply = move |request: tdns_transport::ClientRequest| {
                            let query = Message::from_vec(&request.payload).unwrap();
                            seen_tx
                                .send((request.payload.len(), query.clone()))
                                .unwrap();
                            let mut answer =
                                Message::response(query.metadata.id, query.metadata.op_code);
                            answer.queries.clone_from(&query.queries);
                            answer.add_answer(peer_rr.clone());
                            if let Some(mut opt) = query.edns {
                                opt.options_mut().remove(EdnsCode::Padding);
                                if enabled {
                                    opt.options_mut()
                                        .insert(EdnsOption::Unknown(12, vec![0; 31]));
                                }
                                answer.set_edns(opt);
                            }
                            std::future::ready(Some(answer.to_vec().unwrap()))
                        };
                        let shutdown = async {
                            let _ = stop_rx.await;
                        };
                        if protocol == "Tls" {
                            serve_dot(
                                listener,
                                &identity,
                                IngressLimits::default(),
                                reply,
                                shutdown,
                            )
                            .await
                            .unwrap();
                        } else {
                            serve_doh2(
                                listener,
                                &identity,
                                IngressLimits::default(),
                                reply,
                                shutdown,
                            )
                            .await
                            .unwrap();
                        }
                    });
            });
            let peer = ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            std::fs::write(&config, serde_json::json!({
                "networkGroupMap": {"127.0.0.1/32":"one"},
                "forwarders": [{"name":"peer","forwarderProtocol":protocol,"dnssecValidation":false,
                    "forwarderAddresses":[format!("{scheme}://localhost:{}{path} ({peer})", peer.port())]}],
                "groups": [{"name":"one","forwardings":[{"domains":[domain],"forwarders":["peer"]}]}]
            }).to_string()).unwrap();
            let flags = if enabled {
                &["--forwarder-edns-padding"][..]
            } else {
                &[][..]
            };
            let (mut daemon, listener) = start_with_options(&config, None, Some(&ca), flags);
            let mut query = Message::query();
            query.metadata.recursion_desired = true;
            query.add_query(Query::query(name.clone(), RecordType::A));
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            query.set_edns(edns);
            for id in [21, 22] {
                query.metadata.id = id;
                let wire = query.to_vec().unwrap();
                client.send_to(&wire, listener).unwrap();
                let mut buf = [0; 1232];
                let (size, from) = client.recv_from(&mut buf).unwrap();
                assert_eq!(from, listener);
                let reply = Message::from_vec(&buf[..size]).unwrap();
                assert_eq!(reply.metadata.id, id);
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::NoError,
                    "{protocol} padding={enabled}, id={id}: {:?}",
                    ede_details(&reply)
                );
                assert_eq!(reply.queries, query.queries);
                assert_eq!(reply.answers.len(), 1);
                assert_eq!(reply.answers[0].name, name);
                assert_eq!(reply.answers[0].data, rr.data);
                assert!((59..=60).contains(&reply.answers[0].ttl));
                assert!(
                    reply
                        .edns
                        .unwrap()
                        .options()
                        .get(EdnsCode::Padding)
                        .is_none()
                );
                if id == 21 {
                    let (size, observed) = seen_rx.recv_timeout(Duration::from_secs(1)).unwrap();
                    assert_eq!(observed.queries, query.queries);
                    assert!(observed.metadata.recursion_desired);
                    assert_eq!(wire.len(), 56);
                    let opt = observed.edns.unwrap();
                    assert_eq!(opt.max_payload(), 1232);
                    let pads = opt.options().get_all(EdnsCode::Padding);
                    if enabled {
                        assert_eq!(size, 128);
                        assert_eq!(
                            pads,
                            vec![&EdnsOption::Unknown(12, vec![0; 128 - wire.len() - 4])]
                        );
                    } else {
                        assert_eq!(size, wire.len());
                        assert!(pads.is_empty());
                    }
                }
            }
            assert!(matches!(
                seen_rx.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            stop(&mut daemon);
            stop_tx.send(()).unwrap();
            server.join().unwrap();
        }
    }
}

#[test]
fn s05_forward_002_http1_fallback_replays_pinned_reference() {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-doh-forwarding-reference.json"
    ))
    .unwrap();
    let trial = &reference["trials"][1];
    assert_eq!(trial["scenario"], "http1-valid");
    assert_eq!(trial["http_version"], "HTTP/1.1");
    assert_eq!(trial["peer_request_count"], 1);
    let scratch = Scratch::new();
    let ca = scratch.0.join("upstream-ca.pem");
    let config = scratch.0.join("forwarding.json");
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
        ),
    )
    .unwrap();
    let mut tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_address = peer.local_addr().unwrap();
    let (observed_tx, observed_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (socket, _) = peer.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(tls)).unwrap(), socket);
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        let header_end = loop {
            let size = stream.read(&mut buffer).unwrap();
            assert_ne!(size, 0);
            request.extend_from_slice(&buffer[..size]);
            assert!(request.len() < 8192);
            if let Some(position) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                break position + 4;
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
        assert!(headers.starts_with("post /dns-query http/1.1\r\n"));
        assert!(headers.contains(&format!("host: localhost:{}\r\n", peer_address.port())));
        assert!(headers.contains("content-type: application/dns-message\r\n"));
        assert!(headers.contains("accept: application/dns-message\r\n"));
        let length = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap()
            .trim()
            .parse::<usize>()
            .unwrap();
        while request.len() < header_end + length {
            let size = stream.read(&mut buffer).unwrap();
            assert_ne!(size, 0);
            request.extend_from_slice(&buffer[..size]);
        }
        let query = Message::from_vec(&request[header_end..header_end + length]).unwrap();
        observed_tx.send((headers, query.clone())).unwrap();
        let mut answer = Message::new(
            query.metadata.id,
            MessageType::Response,
            query.metadata.op_code,
        );
        answer.queries.clone_from(&query.queries);
        answer.metadata.recursion_desired = query.metadata.recursion_desired;
        answer.metadata.recursion_available = true;
        answer.add_answer(Record::from_rdata(
            query.queries[0].name.clone(),
            60,
            RData::A(A("192.0.2.45".parse().unwrap())),
        ));
        let wire = answer.to_vec().unwrap();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    wire.len()
                )
                .as_bytes(),
            )
            .unwrap();
        stream.write_all(&wire).unwrap();
        stream.flush().unwrap();
        drop(stream);
        peer.set_nonblocking(true).unwrap();
        let quiet_until = Instant::now() + Duration::from_millis(250);
        while Instant::now() < quiet_until {
            match peer.accept() {
                Ok(_) => panic!("warm DoH query opened another peer connection"),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("DoH peer accept failed: {error}"),
            }
        }
    });
    let endpoint = format!(
        "https://localhost:{}/dns-query ({peer_address})",
        peer_address.port()
    );
    std::fs::write(
        &config,
        serde_json::json!({
            "networkGroupMap": {"127.0.0.1/32":"one"},
            "forwarders": [{"name":"peer","forwarderProtocol":"Https","forwarderAddresses":[endpoint],"dnssecValidation":false}],
            "groups": [{"name":"one","forwardings":[{"domains":["doh-forward.lab.example.com"],"forwarders":["peer"]}]}]
        })
        .to_string(),
    )
    .unwrap();
    let (mut daemon, listener) = start_with_ca(&config, None, Some(&ca));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buffer = [0; 4096];
    let mut query = Message::new(32202, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    query.set_edns(edns);
    query.add_query(Query::query(
        Name::from_ascii("doh-forward.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    for (index, expected) in trial["replies"].as_array().unwrap().iter().enumerate() {
        query.metadata.id = 32202 + index as u16;
        client.send_to(&query.to_vec().unwrap(), listener).unwrap();
        let (size, _) = client.recv_from(&mut buffer).unwrap();
        let reply = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(reply.metadata.id, expected["id"].as_u64().unwrap() as u16);
        assert_eq!(
            u16::from(reply.metadata.response_code),
            expected["rcode"].as_u64().unwrap() as u16
        );
        assert_eq!(
            reply.metadata.authentic_data,
            expected["ad"].as_bool().unwrap()
        );
        assert_eq!(
            reply.metadata.checking_disabled,
            expected["cd"].as_bool().unwrap()
        );
        assert_eq!(
            reply.metadata.recursion_available,
            expected["ra"].as_bool().unwrap()
        );
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].ttl, 60);
        assert_eq!(
            reply.answers[0].data,
            RData::A(A("192.0.2.45".parse().unwrap()))
        );
    }
    let (_, upstream) = observed_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(upstream.metadata.id, 0);
    assert_eq!(
        upstream.queries[0].name.to_string(),
        "doh-forward.lab.example.com."
    );
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    stop(&mut daemon);
    server.join().unwrap();
}

#[test]
fn s05_forward_002_doh_age_daemon_replays_pinned_reference() {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-doh-forwarding-reference.json"
    ))
    .unwrap();
    let input: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-doh-forwarding-inputs.json"
    ))
    .unwrap();
    let name = input["name"].as_str().unwrap();
    for (index, age, expected_ttl, expected_requests) in
        [(5, 30, 30u32, 1usize), (6, 70, 0u32, 2usize)]
    {
        let trial = &reference["trials"][index];
        assert_eq!(trial["scenario"], input["trials"][index]["scenario"]);
        assert_eq!(input["trials"][index]["age"], age);
        assert_eq!(trial["age_header"], age);
        assert_eq!(trial["http_version"], "HTTP/2");
        assert_eq!(trial["peer_request_count"], 1);
        assert_eq!(trial["replies"][0]["ttl"], 60);
        assert_eq!(trial["replies"][1]["ttl"], 60);

        let scratch = Scratch::new();
        let ca = scratch.0.join("upstream-ca.pem");
        let config = scratch.0.join("forwarding.json");
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        std::fs::write(
            &ca,
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref())
            ),
        )
        .unwrap();
        let mut tls = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pair.cert.der().clone()],
            PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let (ready_tx, ready_rx) = mpsc::channel();
        let (observed_tx, observed_rx) = mpsc::channel();
        let name_for_peer = name.to_owned();
        let server = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                ready_tx.send(listener.local_addr().unwrap()).unwrap();
                for _ in 0..expected_requests {
                    let (stream, _) =
                        tokio::time::timeout(Duration::from_secs(3), listener.accept())
                            .await
                            .unwrap()
                            .unwrap();
                    let tls = acceptor.accept(stream).await.unwrap();
                    let mut connection = h2::server::handshake(tls).await.unwrap();
                    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                    assert_eq!(request.version(), http::Version::HTTP_2);
                    assert_eq!(request.uri().path(), "/dns-query");
                    assert_eq!(request.method(), http::Method::POST);
                    assert_eq!(
                        request.headers()[http::header::CONTENT_TYPE],
                        "application/dns-message"
                    );
                    assert_eq!(
                        request.headers()[http::header::ACCEPT],
                        "application/dns-message"
                    );
                    let mut body = request.into_body();
                    let mut query_wire = Vec::new();
                    while let Some(chunk) = body.data().await {
                        query_wire.extend_from_slice(&chunk.unwrap());
                    }
                    let query = Message::from_vec(&query_wire).unwrap();
                    assert_eq!(query.metadata.id, 0);
                    assert_eq!(
                        query.queries[0].name.to_string(),
                        format!("{name_for_peer}.")
                    );
                    observed_tx.send(query.metadata.id).unwrap();
                    let mut answer = Message::new(0, MessageType::Response, query.metadata.op_code);
                    answer.queries.clone_from(&query.queries);
                    answer.metadata.recursion_desired = query.metadata.recursion_desired;
                    answer.metadata.recursion_available = true;
                    answer.add_answer(Record::from_rdata(
                        query.queries[0].name.clone(),
                        60,
                        RData::A(A("192.0.2.45".parse().unwrap())),
                    ));
                    let wire = answer.to_vec().unwrap();
                    let response = http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .header(http::header::AGE, age.to_string())
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    send.send_data(bytes::Bytes::from(wire), true).unwrap();
                    while connection.accept().await.is_some() {}
                }
            });
        });
        let peer: SocketAddr = ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let endpoint = format!("https://localhost:{}/dns-query ({peer})", peer.port());
        std::fs::write(
            &config,
            serde_json::json!({
                "networkGroupMap": {"127.0.0.1/32":"one"},
                "forwarders": [{"name":"peer","forwarderProtocol":"Https","forwarderAddresses":[endpoint],"dnssecValidation":false}],
                "groups": [{"name":"one","forwardings":[{"domains":[name],"forwarders":["peer"]}]}]
            })
            .to_string(),
        )
        .unwrap();
        let (mut daemon, listener) = start_with_ca(&config, None, Some(&ca));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut query = Message::new(0, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii(format!("{name}.")).unwrap(),
            RecordType::A,
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        query.set_edns(edns);
        let mut buffer = [0; 4096];
        for phase in 0..2 {
            let expected = &trial["replies"][phase];
            query.metadata.id = expected["id"].as_u64().unwrap() as u16;
            client.send_to(&query.to_vec().unwrap(), listener).unwrap();
            let (size, _) = client.recv_from(&mut buffer).unwrap();
            let reply = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(reply.metadata.id, query.metadata.id);
            assert_eq!(reply.queries, query.queries);
            assert_eq!(
                u16::from(reply.metadata.response_code),
                expected["rcode"].as_u64().unwrap() as u16
            );
            assert_eq!(
                reply.metadata.authentic_data,
                expected["ad"].as_bool().unwrap()
            );
            assert_eq!(
                reply.metadata.checking_disabled,
                expected["cd"].as_bool().unwrap()
            );
            assert_eq!(
                reply.metadata.recursion_available,
                expected["ra"].as_bool().unwrap()
            );
            assert_eq!(
                reply.metadata.recursion_desired,
                query.metadata.recursion_desired
            );
            assert!(
                reply
                    .edns
                    .as_ref()
                    .is_none_or(|edns| { edns.options().get(EdnsCode::Unknown(15)).is_none() })
            );
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(
                reply.answers[0].data,
                RData::A(A("192.0.2.45".parse().unwrap()))
            );
            let ttl_range = if phase == 0 {
                expected_ttl..=expected_ttl
            } else {
                expected_ttl.saturating_sub(1)..=expected_ttl
            };
            assert!(
                ttl_range.contains(&reply.answers[0].ttl),
                "{} phase {phase}: TTL {}",
                trial["scenario"],
                reply.answers[0].ttl
            );
        }
        stop(&mut daemon);
        server.join().unwrap();
        let observations: Vec<_> = observed_rx.try_iter().collect();
        assert_eq!(observations, vec![0; expected_requests]);
    }
}

#[test]
fn s05_stale_001_routed_negative_answer_keeps_soa_and_ede_on_warm_read() {
    let scratch = Scratch::new();
    let config = scratch.0.join("negative-forwarding.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.1/32":"one"},
        "forwarders": [{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups": [{"name":"one","forwardings":[{"domains":["negative.example"],"forwarders":["peer"]}]}]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start(&config, None);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut query = Message::new(55001, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("negative.example.").unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let mut buffer = [0; 4096];
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.queries, query.queries);
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.metadata.response_code = ResponseCode::NXDomain;
    answer.queries.clone_from(&upstream.queries);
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
            40,
        )),
    ));
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(15, vec![0, 0]));
    answer.set_edns(edns);
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let cold = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(cold.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(cold.authorities.len(), 1);

    query.metadata.id = 55002;
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(warm.metadata.id, 55002);
    assert_eq!(warm.metadata.response_code, ResponseCode::NXDomain);
    assert!(warm.authorities[0].ttl <= 40);
    assert!(
        matches!(warm.edns.as_ref().and_then(|edns| edns.options().get(EdnsCode::Unknown(15))), Some(EdnsOption::Unknown(15, bytes)) if bytes == &[0, 0])
    );
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    stop(&mut daemon);
}

#[test]
fn s05_forward_002_adaptive_health_configuration_runs_and_rejects_bad_limits() {
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let health = scratch.0.join("health.json");
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let config = serde_json::json!({"networkGroupMap":{"127.0.0.1/32":"one"},
        "forwarders":[{"name":"peer","forwarderProtocol":"Udp","forwarderAddresses":[peer.local_addr().unwrap().to_string()],"dnssecValidation":false}],
        "groups":[{"name":"one","forwardings":[{"domains":["adaptive.example"],"forwarders":["peer"]}]}]});
    std::fs::write(&path, config.to_string()).unwrap();
    std::fs::write(&health, "{}").unwrap();
    let (mut daemon, listener) = start_with_options(
        &path,
        None,
        None,
        &["--forwarder-adaptive-health", health.to_str().unwrap()],
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("adaptive.example.").unwrap(),
        RecordType::A,
    ));
    client.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let mut buffer = [0; 2048];
    let (n, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..n]).unwrap();
    let mut response = Message::response(upstream.metadata.id, OpCode::Query);
    response.add_query(upstream.queries[0].clone());
    response.add_answer(Record::from_rdata(
        upstream.queries[0].name().clone(),
        30,
        RData::A(A([192, 0, 2, 1].into())),
    ));
    peer.send_to(&response.to_vec().unwrap(), source).unwrap();
    let n = client.recv(&mut buffer).unwrap();
    let reply = Message::from_vec(&buffer[..n]).unwrap();
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers.len(), 1);
    stop(&mut daemon);
    std::fs::write(&health, "{\"retry_min_ms\":0}").unwrap();
    let rejected = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--forwarding-config",
        ])
        .arg(&path)
        .arg("--forwarder-adaptive-health")
        .arg(&health)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("adaptive health"));
    let conflict = Command::new(DAEMON)
        .args(["--forwarding-config"])
        .arg(&path)
        .args(["--forwarder-health", "--forwarder-adaptive-health"])
        .arg(&health)
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("replaces --forwarder-health"));
}
