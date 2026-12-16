use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::net::TcpSocket;

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");
static SCRATCH_ID: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        loop {
            let id = SCRATCH_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("tdnsd-view-admission-{}-{id}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("view admission scratch: {error}"),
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

fn start(config: &PathBuf) -> (Daemon, SocketAddr) {
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
        ])
        .arg("--forwarding-config")
        .arg(config)
        .args([
            "--resolver-active",
            "1",
            "--resolver-waiters",
            "128",
            "--dns-request-timeout-ms",
            "1000",
            "--dns-slots-per-peer",
            "64",
        ])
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

fn tcp_from(source: IpAddr, destination: SocketAddr) -> TcpStream {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::new(source, 0)).unwrap();
    let stream = runtime
        .block_on(socket.connect(destination))
        .unwrap()
        .into_std()
        .unwrap();
    stream.set_nonblocking(false).unwrap();
    assert_eq!(stream.local_addr().unwrap().ip(), source);
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
}

fn reply(request: &Message, address: &str, ttl: u32) -> Vec<u8> {
    let mut response = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    response.queries.clone_from(&request.queries);
    response.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        ttl,
        RData::A(A(address.parse().unwrap())),
    ));
    response.to_vec().unwrap()
}

fn query(id: u16, name: &str, udp_limit: u16) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(format!("{name}.")).unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(udp_limit);
    message.set_edns(edns);
    message.to_vec().unwrap()
}

fn no_peer_packet(peer: &UdpSocket, buffer: &mut [u8]) {
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        matches!(peer.recv_from(buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
}

#[test]
fn s05_admission_001_cross_view_full_queue_forward() {
    run(0);
}

#[test]
fn s05_admission_001_cross_view_full_queue_reverse() {
    run(1);
}

fn run(active_view: usize) {
    let input_text = if active_view == 0 {
        include_str!("../../../evidence/s05/resolver-view-admission-inputs.json")
    } else {
        include_str!("../../../evidence/s05/resolver-view-admission-reverse-inputs.json")
    };
    let report_text = if active_view == 0 {
        include_str!("../../../evidence/s05/resolver-view-admission-reference.json")
    } else {
        include_str!("../../../evidence/s05/resolver-view-admission-reverse-reference.json")
    };
    let inputs: serde_json::Value = serde_json::from_str(input_text).unwrap();
    let report: serde_json::Value = serde_json::from_str(report_text).unwrap();
    let expected = &report["trials"][0];
    assert_eq!(expected["active_view"], active_view);
    assert_eq!(inputs["queue_size"], 50);
    assert_eq!(inputs["client_timeout_ms"], 1000);
    let peer0 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peers = [&peer0, &peer1];
    let scratch = Scratch::new();
    let config = scratch.0.join("forwarding.json");
    let document = serde_json::json!({
        "networkGroupMap": {"127.0.0.31/32":"view0", "127.0.0.32/32":"view1"},
        "forwarders": [
            {"name":"peer0", "forwarderProtocol":"Udp", "forwarderAddresses":[peer0.local_addr().unwrap().to_string()], "dnssecValidation":false},
            {"name":"peer1", "forwarderProtocol":"Udp", "forwarderAddresses":[peer1.local_addr().unwrap().to_string()], "dnssecValidation":false}
        ],
        "groups": [
            {"name":"view0", "forwardings":[{"domains":["lab.example.com"], "forwarders":["peer0"]}]},
            {"name":"view1", "forwardings":[{"domains":["lab.example.com"], "forwarders":["peer1"]}]}
        ]
    });
    std::fs::write(&config, document.to_string()).unwrap();
    let (mut daemon, listener) = start(&config);
    let active_ip: IpAddr = inputs["clients"][active_view]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let excluded_view = 1 - active_view;
    let excluded_ip: IpAddr = inputs["clients"][excluded_view]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let queue_size = inputs["queue_size"].as_u64().unwrap() as usize;
    let udp_limit = inputs["udp_limit"].as_u64().unwrap() as u16;
    let ttl = inputs["ttl"].as_u64().unwrap() as u32;
    let first_id = inputs["first_id"].as_u64().unwrap() as u16;
    let clients: Vec<UdpSocket> = (0..=queue_size)
        .map(|_| {
            let socket = UdpSocket::bind(SocketAddr::new(active_ip, 0)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
        })
        .collect();
    let excluded = UdpSocket::bind(SocketAddr::new(excluded_ip, 0)).unwrap();
    excluded
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buffer = [0; 4096];

    let mut tcp_control = tcp_from(active_ip, listener);
    let control = query(first_id - 1, "route-control.lab.example.com", udp_limit);
    tcp_control
        .write_all(&u16::try_from(control.len()).unwrap().to_be_bytes())
        .unwrap();
    tcp_control.write_all(&control).unwrap();
    peers[active_view]
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (size, source) = peers[active_view].recv_from(&mut buffer).unwrap();
    let upstream_control = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        upstream_control.queries[0].name.to_ascii(),
        "route-control.lab.example.com."
    );
    peers[active_view]
        .send_to(
            &reply(
                &upstream_control,
                inputs["addresses"][active_view].as_str().unwrap(),
                ttl,
            ),
            source,
        )
        .unwrap();
    let mut control_prefix = [0; 2];
    tcp_control.read_exact(&mut control_prefix).unwrap();
    let mut control_frame = vec![0; usize::from(u16::from_be_bytes(control_prefix))];
    tcp_control.read_exact(&mut control_frame).unwrap();
    let control_reply = Message::from_vec(&control_frame).unwrap();
    assert_eq!(
        control_reply.answers[0].data,
        RData::A(A(inputs["addresses"][active_view]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    drop(tcp_control);
    no_peer_packet(peers[excluded_view], &mut buffer);

    clients[0]
        .send_to(
            &query(first_id, "held0.lab.example.com", udp_limit),
            listener,
        )
        .unwrap();
    peers[active_view]
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (size, held_source) = peers[active_view].recv_from(&mut buffer).unwrap();
    let held = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(held.queries[0].name.to_ascii(), "held0.lab.example.com.");
    no_peer_packet(peers[excluded_view], &mut buffer);
    for (index, client) in clients.iter().enumerate().take(queue_size + 1).skip(1) {
        client
            .send_to(
                &query(
                    first_id + index as u16,
                    &format!("held{index}.lab.example.com"),
                    udp_limit,
                ),
                listener,
            )
            .unwrap();
    }
    thread::sleep(Duration::from_millis(100));
    no_peer_packet(peers[active_view], &mut buffer);
    no_peer_packet(peers[excluded_view], &mut buffer);

    let mut tcp = tcp_from(active_ip, listener);
    let cancel_id = expected["cancel_query"]["id"].as_u64().unwrap() as u16;
    let cancel = query(cancel_id, "held0.lab.example.com", udp_limit);
    tcp.write_all(&u16::try_from(cancel.len()).unwrap().to_be_bytes())
        .unwrap();
    tcp.write_all(&cancel).unwrap();
    tcp.set_read_timeout(Some(Duration::from_millis(25)))
        .unwrap();
    assert!(
        matches!(tcp.read(&mut buffer[..1]), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    drop(tcp);
    thread::sleep(Duration::from_millis(
        inputs["cancel_wait_ms"].as_u64().unwrap(),
    ));
    no_peer_packet(peers[active_view], &mut buffer);
    no_peer_packet(peers[excluded_view], &mut buffer);

    let overflow_id = expected["overflow_query"]["id"].as_u64().unwrap() as u16;
    excluded
        .send_to(
            &query(overflow_id, "held0.lab.example.com", udp_limit),
            listener,
        )
        .unwrap();
    excluded
        .set_read_timeout(Some(Duration::from_millis(
            inputs["drop_observation_ms"].as_u64().unwrap(),
        )))
        .unwrap();
    let observation = Instant::now();
    assert!(
        matches!(excluded.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    assert!(
        observation.elapsed()
            >= Duration::from_millis(inputs["drop_observation_ms"].as_u64().unwrap())
    );
    no_peer_packet(peers[active_view], &mut buffer);
    no_peer_packet(peers[excluded_view], &mut buffer);

    peers[active_view]
        .send_to(
            &reply(
                &held,
                inputs["addresses"][active_view].as_str().unwrap(),
                ttl,
            ),
            held_source,
        )
        .unwrap();
    peers[active_view]
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut drained = HashSet::new();
    for _ in 0..queue_size {
        let (size, source) = peers[active_view].recv_from(&mut buffer).unwrap();
        let request = Message::from_vec(&buffer[..size]).unwrap();
        assert!(request.metadata.recursion_desired);
        assert!(!request.metadata.checking_disabled);
        assert!(
            request
                .edns
                .as_ref()
                .is_some_and(|edns| !edns.flags().dnssec_ok && edns.max_payload() == udp_limit)
        );
        assert!(drained.insert(request.queries[0].name.to_ascii()));
        peers[active_view]
            .send_to(
                &reply(
                    &request,
                    inputs["addresses"][active_view].as_str().unwrap(),
                    ttl,
                ),
                source,
            )
            .unwrap();
    }
    assert_eq!(
        drained,
        expected["drained_peer"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| format!("{}.", row["name"].as_str().unwrap()))
            .collect()
    );
    no_peer_packet(peers[excluded_view], &mut buffer);

    let retry_id = expected["retry"]["id"].as_u64().unwrap() as u16;
    excluded
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    excluded
        .send_to(
            &query(retry_id, "held0.lab.example.com", udp_limit),
            listener,
        )
        .unwrap();
    peers[excluded_view]
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (size, source) = peers[excluded_view].recv_from(&mut buffer).unwrap();
    let retry = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(retry.queries[0].name.to_ascii(), "held0.lab.example.com.");
    peers[excluded_view]
        .send_to(
            &reply(&retry, expected["retry"]["answer"].as_str().unwrap(), ttl),
            source,
        )
        .unwrap();
    let (size, source) = excluded.recv_from(&mut buffer).unwrap();
    assert_eq!(source, listener);
    let recovered = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(recovered.metadata.id, retry_id);
    assert_eq!(
        recovered.answers[0].data,
        RData::A(A(expected["retry"]["answer"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()))
    );
    no_peer_packet(peers[active_view], &mut buffer);
    stop(&mut daemon);
}
