#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use rustls::pki_types::PrivateKeyDer;
use serde_json::{Value, json};
use tdns_transport::{
    IngressLimits, QuicListener, QuicProtocol, TlsIdentity, serve_doh2, serve_dot,
};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");
const QUERY_NAME: &str = "switch.reload.example.";
const PEER_A_ANSWER: A = A::new(192, 0, 2, 10);
const PEER_B_ANSWER: A = A::new(192, 0, 2, 20);
const WAIT: Duration = Duration::from_secs(3);
static SCRATCH_ID: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        loop {
            let id = SCRATCH_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "tdnsd-forwarding-reload-{}-{id}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create forwarding reload scratch: {error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Peer {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

struct HeldPeer {
    addr: SocketAddr,
    received: mpsc::Receiver<()>,
    release: Option<mpsc::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

struct DotPeer {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

struct DohPeer {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

struct DoqPeer {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

fn peer_identity() -> (TlsIdentity, Vec<u8>) {
    let pair = rcgen::generate_simple_self_signed(vec!["peer.reload.example".to_owned()]).unwrap();
    let ca_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
    )
    .into_bytes();
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    (identity, ca_pem)
}

fn answer_request(request: &[u8], answer: A) -> Option<Vec<u8>> {
    let query = Message::from_vec(request).ok()?;
    if query.queries.len() != 1 {
        return None;
    }
    let mut reply = Message::new(
        query.metadata.id,
        MessageType::Response,
        query.metadata.op_code,
    );
    reply.queries.clone_from(&query.queries);
    reply.add_answer(Record::from_rdata(
        query.queries[0].name.clone(),
        60,
        RData::A(answer),
    ));
    reply.to_vec().ok()
}

impl DotPeer {
    fn new(answer: A) -> (Self, Vec<u8>) {
        let (identity, ca_pem) = peer_identity();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let worker = thread::spawn(move || {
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
                        let count = Arc::clone(&count);
                        async move {
                            count.fetch_add(1, Ordering::Relaxed);
                            let query = Message::from_vec(&request.payload).ok()?;
                            if query.queries.len() != 1 {
                                return None;
                            }
                            let mut reply = Message::new(
                                query.metadata.id,
                                MessageType::Response,
                                query.metadata.op_code,
                            );
                            reply.queries.clone_from(&query.queries);
                            reply.add_answer(Record::from_rdata(
                                query.queries[0].name.clone(),
                                60,
                                RData::A(answer),
                            ));
                            reply.to_vec().ok()
                        }
                    },
                    async move {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
                .unwrap();
            });
        });
        let addr = ready_rx.recv_timeout(WAIT).unwrap();
        (
            Self {
                addr,
                requests,
                shutdown: Some(shutdown_tx),
                worker: Some(worker),
            },
            ca_pem,
        )
    }

    fn count(&self) -> usize {
        self.requests.load(Ordering::Acquire)
    }
}

impl DohPeer {
    fn new(answer: A) -> (Self, Vec<u8>) {
        let (identity, ca_pem) = peer_identity();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let worker = thread::spawn(move || {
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
                        let count = Arc::clone(&count);
                        async move {
                            count.fetch_add(1, Ordering::Relaxed);
                            answer_request(&request.payload, answer)
                        }
                    },
                    async move {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
                .unwrap();
            });
        });
        let addr = ready_rx.recv_timeout(WAIT).unwrap();
        (
            Self {
                addr,
                requests,
                shutdown: Some(shutdown_tx),
                worker: Some(worker),
            },
            ca_pem,
        )
    }

    fn count(&self) -> usize {
        self.requests.load(Ordering::Acquire)
    }
}

impl Drop for DohPeer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl DoqPeer {
    fn new(answer: A) -> (Self, Vec<u8>) {
        let (identity, ca_pem) = peer_identity();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let worker = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = QuicListener::bind(
                    "127.0.0.1:0".parse().unwrap(),
                    QuicProtocol::Doq,
                    &identity,
                    IngressLimits::default(),
                )
                .unwrap();
                ready_tx.send(listener.local_addr().unwrap()).unwrap();
                listener
                    .serve(
                        move |request| {
                            let count = Arc::clone(&count);
                            async move {
                                count.fetch_add(1, Ordering::Relaxed);
                                answer_request(&request.payload, answer)
                            }
                        },
                        async move {
                            let _ = shutdown_rx.await;
                        },
                    )
                    .await
                    .unwrap();
            });
        });
        let addr = ready_rx.recv_timeout(WAIT).unwrap();
        (
            Self {
                addr,
                requests,
                shutdown: Some(shutdown_tx),
                worker: Some(worker),
            },
            ca_pem,
        )
    }

    fn count(&self) -> usize {
        self.requests.load(Ordering::Acquire)
    }
}

impl Drop for DoqPeer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for DotPeer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl HeldPeer {
    fn new(answer: A) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let (received_tx, received) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut wire = [0; 4096];
            let (length, client) = loop {
                match socket.recv_from(&mut wire) {
                    Ok(received) => break received,
                    Err(error)
                        if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                    {
                        continue;
                    }
                    Err(_) => return,
                }
            };
            let Ok(request) = Message::from_vec(&wire[..length]) else {
                return;
            };
            if request.metadata.message_type != MessageType::Query || request.queries.len() != 1 {
                return;
            }
            let _ = received_tx.send(());
            if release_rx.recv_timeout(WAIT).is_err() {
                return;
            }
            let mut reply = Message::new(
                request.metadata.id,
                MessageType::Response,
                request.metadata.op_code,
            );
            reply.queries.clone_from(&request.queries);
            reply.add_answer(Record::from_rdata(
                request.queries[0].name.clone(),
                60,
                RData::A(answer),
            ));
            let _ = socket.send_to(&reply.to_vec().unwrap(), client);
        });
        Self {
            addr,
            received,
            release: Some(release),
            worker: Some(worker),
        }
    }

    fn wait_for_query(&self) {
        self.received
            .recv_timeout(WAIT)
            .expect("held peer did not receive the query");
    }

    fn release(&mut self) {
        if let Some(release) = self.release.take() {
            release.send(()).expect("held peer worker exited early");
        }
    }
}

impl Drop for HeldPeer {
    fn drop(&mut self) {
        self.release.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Peer {
    fn new(answer: A) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let count = Arc::clone(&requests);
        let quit = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let mut wire = [0; 4096];
            while !quit.load(Ordering::Acquire) {
                let (length, client) = match socket.recv_from(&mut wire) {
                    Ok(received) => received,
                    Err(error)
                        if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                    {
                        continue;
                    }
                    Err(_) => return,
                };
                let Ok(request) = Message::from_vec(&wire[..length]) else {
                    continue;
                };
                if request.metadata.message_type != MessageType::Query || request.queries.len() != 1
                {
                    continue;
                }
                count.fetch_add(1, Ordering::Relaxed);
                let mut reply = Message::new(
                    request.metadata.id,
                    MessageType::Response,
                    request.metadata.op_code,
                );
                reply.queries.clone_from(&request.queries);
                reply.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    60,
                    RData::A(answer),
                ));
                let _ = socket.send_to(&reply.to_vec().unwrap(), client);
            }
        });
        Self {
            addr,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn count(&self) -> usize {
        self.requests.load(Ordering::Acquire)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Daemon {
    child: Child,
    addr: SocketAddr,
    events: mpsc::Receiver<String>,
}

impl Daemon {
    fn start(config: &Path) -> Self {
        Self::start_with_ca(config, None)
    }

    fn start_with_ca(config: &Path, ca: Option<&Path>) -> Self {
        Self::start_with_persistence(config, ca, None)
    }

    fn start_with_persistence(config: &Path, ca: Option<&Path>, cache: Option<&Path>) -> Self {
        Self::start_with_options(config, ca, cache, false)
    }

    fn start_with_resource_report(config: &Path) -> Self {
        Self::start_with_options(config, None, None, true)
    }

    fn start_with_options(
        config: &Path,
        ca: Option<&Path>,
        cache: Option<&Path>,
        resource_report: bool,
    ) -> Self {
        let mut command = Command::new(DAEMON);
        command.args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--forwarding-config",
        ]);
        command.arg(config);
        if let Some(ca) = ca {
            command.args(["--forwarding-ca"]).arg(ca);
        }
        if let Some(cache) = cache {
            command.args(["--forwarder-cache-persistence"]).arg(cache);
        }
        if resource_report {
            command.arg("--resource-report");
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let output = child.stdout.take().unwrap();
        let errors = child.stderr.take().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if let Some(addr) = line.strip_prefix("DNS listening on ") {
                    let _ = ready_tx.send(addr.parse::<SocketAddr>().unwrap());
                    return;
                }
            }
        });
        let (event_tx, events) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(errors).lines().map_while(Result::ok) {
                let _ = event_tx.send(line);
            }
        });
        let addr = ready_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|error| {
                let _ = child.kill();
                let _ = child.wait();
                panic!("forwarding daemon startup: {error}");
            });
        Self {
            child,
            addr,
            events,
        }
    }

    fn reload(&self) {
        assert!(
            Command::new("kill")
                .args(["-HUP", &self.child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    fn sample_resources(&self) {
        assert!(
            Command::new("kill")
                .args(["-USR1", &self.child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    fn terminate(&mut self) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(self.child.wait().unwrap().code(), Some(0));
    }

    fn event(&self, prefix: &str) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let line = self
                .events
                .recv_timeout(remaining)
                .unwrap_or_else(|error| panic!("missing daemon event {prefix:?}: {error}"));
            if line.starts_with(prefix) {
                return line;
            }
        }
    }
}

fn forwarding_config_with_dot(dot: SocketAddr, udp: SocketAddr, exact_dot: bool) -> Value {
    let mut config = forwarding_config(dot, udp, exact_dot);
    config["forwarders"][0]["forwarderProtocol"] = json!("Tls");
    config["forwarders"][0]["forwarderAddresses"] =
        json!([format!("tls://peer.reload.example:{} ({dot})", dot.port())]);
    config
}

fn forwarding_config_with_doh(doh: SocketAddr, udp: SocketAddr, exact_doh: bool) -> Value {
    let mut config = forwarding_config(doh, udp, exact_doh);
    config["forwarders"][0]["forwarderProtocol"] = json!("Https");
    config["forwarders"][0]["forwarderAddresses"] = json!([format!(
        "https://peer.reload.example:{}/dns-query ({doh})",
        doh.port()
    )]);
    config
}

fn forwarding_config_with_doq(doq: SocketAddr, udp: SocketAddr, exact_doq: bool) -> Value {
    let mut config = forwarding_config(doq, udp, exact_doq);
    config["forwarders"][0]["forwarderProtocol"] = json!("Quic");
    config["forwarders"][0]["forwarderAddresses"] =
        json!([format!("quic://peer.reload.example:{} ({doq})", doq.port())]);
    config
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn forwarding_config(peer_a: SocketAddr, peer_b: SocketAddr, exact_rule: bool) -> Value {
    let mut rules = (0..1_000)
        .map(|index| {
            json!({
                "domains": [format!("filler-{index}.scale.example")],
                "forwarders": ["peer-a"]
            })
        })
        .collect::<Vec<_>>();
    rules.push(json!({"domains":["*"],"forwarders":["peer-a"]}));
    rules.push(json!({"domains":["*.reload.example"],"forwarders":["peer-b"]}));
    if exact_rule {
        rules.push(json!({
            "domains": [QUERY_NAME.trim_end_matches('.')],
            "forwarders": ["peer-a"]
        }));
    }
    json!({
        "networkGroupMap": {"127.0.0.0/8": "main"},
        "forwarders": [
            {"name":"peer-a", "forwarderProtocol":"Udp", "forwarderAddresses":[peer_a.to_string()], "dnssecValidation":false},
            {"name":"peer-b", "forwarderProtocol":"Udp", "forwarderAddresses":[peer_b.to_string()], "dnssecValidation":false}
        ],
        "groups": [{"name":"main", "forwardings":rules}]
    })
}

fn replace_config(path: &Path, config: &Value) {
    let next = path.with_extension("next");
    fs::write(&next, config.to_string()).unwrap();
    fs::rename(next, path).unwrap();
}

fn query(id: u16) -> Vec<u8> {
    let mut request = Message::new(id, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(
        Name::from_ascii(QUERY_NAME).unwrap(),
        RecordType::A,
    ));
    request.to_vec().unwrap()
}

fn exchange_message(socket: &UdpSocket, server: SocketAddr, id: u16) -> Result<Message, String> {
    socket
        .send_to(&query(id), server)
        .map_err(|error| error.to_string())?;
    let mut wire = [0; 4096];
    let (length, _) = socket
        .recv_from(&mut wire)
        .map_err(|error| error.to_string())?;
    let reply = Message::from_vec(&wire[..length]).map_err(|error| error.to_string())?;
    if reply.metadata.message_type != MessageType::Response || reply.metadata.id != id {
        return Err(format!("unexpected DNS response: {reply:?}"));
    }
    Ok(reply)
}

fn exchange(socket: &UdpSocket, server: SocketAddr, id: u16) -> Result<A, String> {
    let reply = exchange_message(socket, server, id)?;
    if reply.metadata.response_code != ResponseCode::NoError || reply.answers.len() != 1 {
        return Err(format!("unexpected DNS response: {reply:?}"));
    }
    match reply.answers[0].data {
        RData::A(address) => Ok(address),
        ref other => Err(format!("unexpected answer data: {other:?}")),
    }
}

#[test]
fn s05_multi_cap_002_in_flight_query_keeps_its_published_route() {
    let scratch = Scratch::new();
    let mut peer_a = HeldPeer::new(PEER_A_ANSWER);
    let peer_b = Peer::new(PEER_B_ANSWER);
    let config = scratch.0.join("forwarding.json");
    replace_config(&config, &forwarding_config(peer_a.addr, peer_b.addr, true));
    let daemon = Daemon::start(&config);

    let server = daemon.addr;
    let in_flight = thread::spawn(move || {
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(WAIT)).unwrap();
        exchange(&client, server, 54000)
    });
    peer_a.wait_for_query();

    replace_config(&config, &forwarding_config(peer_a.addr, peer_b.addr, false));
    daemon.reload();
    daemon.event("tdnsd: forwarding published generation=2");
    peer_a.release();
    assert_eq!(in_flight.join().unwrap().unwrap(), PEER_A_ANSWER);

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(
        exchange(&client, daemon.addr, 54001).unwrap(),
        PEER_B_ANSWER
    );
}

#[test]
fn s05_cache_persistence_001_forwarding_reload_rebinds_the_saved_policy() {
    let scratch = Scratch::new();
    let config = scratch.0.join("forwarding.json");
    let snapshot = scratch.0.join("answers.cache");
    let peer_a = Peer::new(PEER_A_ANSWER);
    let peer_b = Peer::new(PEER_B_ANSWER);
    replace_config(&config, &forwarding_config(peer_a.addr, peer_b.addr, true));
    let daemon = Daemon::start_with_persistence(&config, None, Some(&snapshot));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(
        exchange(&client, daemon.addr, 54010).unwrap(),
        PEER_A_ANSWER
    );
    assert_eq!((peer_a.count(), peer_b.count()), (1, 0));

    let deadline = Instant::now() + WAIT;
    while !snapshot.exists() {
        assert!(
            Instant::now() < deadline,
            "initial snapshot was not published"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let old_snapshot = fs::read(&snapshot).unwrap();
    replace_config(&config, &forwarding_config(peer_a.addr, peer_b.addr, false));
    daemon.reload();
    daemon.event("tdnsd: forwarding published generation=2");
    assert_eq!(
        exchange(&client, daemon.addr, 54011).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!((peer_a.count(), peer_b.count()), (1, 1));

    let deadline = Instant::now() + WAIT;
    let mut new_snapshot = old_snapshot.clone();
    while new_snapshot == old_snapshot {
        assert!(
            Instant::now() < deadline,
            "snapshot did not publish the reloaded forwarding policy"
        );
        thread::sleep(Duration::from_millis(20));
        new_snapshot = fs::read(&snapshot).unwrap();
    }
    drop(daemon);

    let restored = Daemon::start_with_persistence(&config, None, Some(&snapshot));
    assert_eq!(
        exchange(&client, restored.addr, 54012).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(
        peer_b.count(),
        1,
        "restored route answer unexpectedly reached the peer"
    );
}

#[test]
fn s05_multi_cap_003_conflicting_pool_reload_keeps_the_serving_generation() {
    let scratch = Scratch::new();
    let (dot_peer, ca_pem) = DotPeer::new(PEER_A_ANSWER);
    let udp_peer = Peer::new(PEER_B_ANSWER);
    let ca = scratch.0.join("upstream-ca.pem");
    fs::write(&ca, ca_pem).unwrap();
    let config = scratch.0.join("forwarding.json");
    let mut routes = forwarding_config_with_dot(dot_peer.addr, udp_peer.addr, true);
    routes["forwarders"][0]["connectionPool"] = json!({"maxConnections": 1});
    replace_config(&config, &routes);
    let daemon = Daemon::start_with_ca(&config, Some(&ca));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(
        exchange(&client, daemon.addr, 55100).unwrap(),
        PEER_A_ANSWER
    );

    routes["forwarders"][0]["connectionPool"] = json!({"maxConnections": 2});
    replace_config(&config, &routes);
    daemon.reload();
    let event = daemon.event("tdnsd: forwarding ");
    assert!(
        event.starts_with("tdnsd: forwarding reload failed:"),
        "{event}"
    );
    assert!(event.contains("serving generation 1"), "{event}");
    assert_eq!(
        exchange(&client, daemon.addr, 55101).unwrap(),
        PEER_A_ANSWER
    );
    assert_eq!((dot_peer.count(), udp_peer.count()), (1, 0));
}

#[test]
fn s05_multi_cap_003_dot_route_is_rebuilt_and_published_with_new_generation() {
    let scratch = Scratch::new();
    let (dot_peer, ca_pem) = DotPeer::new(PEER_A_ANSWER);
    let udp_peer = Peer::new(PEER_B_ANSWER);
    let ca = scratch.0.join("upstream-ca.pem");
    fs::write(&ca, ca_pem).unwrap();
    let config = scratch.0.join("forwarding.json");
    replace_config(
        &config,
        &forwarding_config_with_dot(dot_peer.addr, udp_peer.addr, true),
    );
    let daemon = Daemon::start_with_ca(&config, Some(&ca));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(
        exchange(&client, daemon.addr, 55000).unwrap(),
        PEER_A_ANSWER
    );
    assert_eq!(dot_peer.count(), 1);

    replace_config(
        &config,
        &forwarding_config(dot_peer.addr, udp_peer.addr, false),
    );
    daemon.reload();
    daemon.event("tdnsd: forwarding published generation=2");
    assert_eq!(
        exchange(&client, daemon.addr, 55001).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(dot_peer.count(), 1);
    assert_eq!(udp_peer.count(), 1);
}

#[test]
fn s05_multi_cap_doh2_route_is_rebuilt_and_published_with_new_generation() {
    let scratch = Scratch::new();
    let (doh_peer, ca_pem) = DohPeer::new(PEER_A_ANSWER);
    let udp_peer = Peer::new(PEER_B_ANSWER);
    let ca = scratch.0.join("upstream-ca.pem");
    fs::write(&ca, ca_pem).unwrap();
    let config = scratch.0.join("forwarding.json");
    replace_config(
        &config,
        &forwarding_config_with_doh(doh_peer.addr, udp_peer.addr, true),
    );
    let daemon = Daemon::start_with_ca(&config, Some(&ca));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(
        exchange(&client, daemon.addr, 57000).unwrap(),
        PEER_A_ANSWER
    );
    assert_eq!(doh_peer.count(), 1);

    replace_config(
        &config,
        &forwarding_config_with_doh(doh_peer.addr, udp_peer.addr, false),
    );
    daemon.reload();
    daemon.event("tdnsd: forwarding published generation=2");
    assert_eq!(
        exchange(&client, daemon.addr, 57001).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(doh_peer.count(), 1);
    assert_eq!(udp_peer.count(), 1);
}

#[test]
fn s05_multi_cap_doq_route_is_rebuilt_and_published_with_new_generation() {
    let scratch = Scratch::new();
    let (doq_peer, ca_pem) = DoqPeer::new(PEER_A_ANSWER);
    let udp_peer = Peer::new(PEER_B_ANSWER);
    let ca = scratch.0.join("upstream-ca.pem");
    fs::write(&ca, ca_pem).unwrap();
    let config = scratch.0.join("forwarding.json");
    replace_config(
        &config,
        &forwarding_config_with_doq(doq_peer.addr, udp_peer.addr, true),
    );
    let daemon = Daemon::start_with_ca(&config, Some(&ca));
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(
        exchange(&client, daemon.addr, 58000).unwrap(),
        PEER_A_ANSWER
    );
    assert_eq!(doq_peer.count(), 1);

    replace_config(
        &config,
        &forwarding_config_with_doq(doq_peer.addr, udp_peer.addr, false),
    );
    daemon.reload();
    daemon.event("tdnsd: forwarding published generation=2");
    assert_eq!(
        exchange(&client, daemon.addr, 58001).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(doq_peer.count(), 1);
    assert_eq!(udp_peer.count(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn s05_multi_cap_004_reload_can_create_the_first_forwarder() {
    let scratch = Scratch::new();
    let peer_a = Peer::new(PEER_A_ANSWER);
    let peer_b = Peer::new(PEER_B_ANSWER);
    let config = scratch.0.join("forwarding.json");
    let mut disabled = forwarding_config(peer_a.addr, peer_b.addr, false);
    disabled["enableForwarding"] = json!(false);
    replace_config(&config, &disabled);
    let mut daemon = Daemon::start_with_resource_report(&config);
    daemon.sample_resources();
    assert!(
        daemon
            .event("forwarder_resource_budget unavailable=true")
            .starts_with("forwarder_resource_budget unavailable=true")
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let no_resolver = exchange_message(&client, daemon.addr, 56000).unwrap();
    assert_eq!(no_resolver.metadata.response_code, ResponseCode::Refused);

    replace_config(&config, &forwarding_config(peer_a.addr, peer_b.addr, false));
    daemon.reload();
    daemon.event("tdnsd: forwarding published generation=2");
    assert_eq!(
        exchange(&client, daemon.addr, 56001).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(peer_a.count(), 0);
    assert_eq!(peer_b.count(), 1);

    daemon.sample_resources();
    let published = daemon.event("forwarder_resource_budget version=3 ");
    assert!(
        published.contains("quiescent=true"),
        "unexpected forwarder sample: {published}"
    );
    let published_sockets = daemon.event("explicit_peer_socket_ownership version=1 ");
    assert!(
        published_sockets.contains("udp_sockets=0"),
        "unexpected published socket sample: {published_sockets}"
    );
    daemon.terminate();
    let shutdown = daemon.event("forwarder_resource_budget version=3 ");
    assert!(
        shutdown.contains("quiescent=true"),
        "unexpected shutdown sample: {shutdown}"
    );
    let shutdown_sockets = daemon.event("explicit_peer_socket_ownership version=1 ");
    assert!(
        shutdown_sockets.contains("udp_sockets=0"),
        "unexpected shutdown socket sample: {shutdown_sockets}"
    );
}

#[test]
fn s05_multi_cap_001_reloads_overlapping_large_rule_group_under_traffic() {
    let scratch = Scratch::new();
    let peer_a = Peer::new(PEER_A_ANSWER);
    let peer_b = Peer::new(PEER_B_ANSWER);
    let config = scratch.0.join("forwarding.json");
    replace_config(&config, &forwarding_config(peer_a.addr, peer_b.addr, true));
    let daemon = Daemon::start(&config);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();

    assert_eq!(
        exchange(&client, daemon.addr, 51000).unwrap(),
        PEER_A_ANSWER
    );
    let peer_a_after_cold = peer_a.count();
    assert_eq!(
        exchange(&client, daemon.addr, 51001).unwrap(),
        PEER_A_ANSWER
    );
    assert_eq!(
        peer_a.count(),
        peer_a_after_cold,
        "warm answer used the peer"
    );

    let stop = Arc::new(AtomicBool::new(false));
    let observed_new = Arc::new(AtomicBool::new(false));
    let failures = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for worker_id in 0..4u16 {
        let stop = Arc::clone(&stop);
        let observed_new = Arc::clone(&observed_new);
        let failures = Arc::clone(&failures);
        let completed = Arc::clone(&completed);
        let server = daemon.addr;
        workers.push(thread::spawn(move || {
            let client = UdpSocket::bind("127.0.0.1:0").unwrap();
            client.set_read_timeout(Some(WAIT)).unwrap();
            let mut offset = 0u16;
            while !stop.load(Ordering::Acquire) {
                let id = 52000u16.wrapping_add(worker_id * 2000).wrapping_add(offset);
                match exchange(&client, server, id) {
                    Ok(answer) if answer == PEER_A_ANSWER => {}
                    Ok(answer) if answer == PEER_B_ANSWER => {
                        observed_new.store(true, Ordering::Release);
                    }
                    Ok(_) | Err(_) => {
                        failures.fetch_add(1, Ordering::Relaxed);
                    }
                }
                completed.fetch_add(1, Ordering::Relaxed);
                offset = offset.wrapping_add(1);
            }
        }));
    }

    replace_config(&config, &forwarding_config(peer_a.addr, peer_b.addr, false));
    daemon.reload();
    daemon.event("tdnsd: forwarding published generation=2");
    let deadline = Instant::now() + WAIT;
    while !observed_new.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(1));
    }
    stop.store(true, Ordering::Release);
    for worker in workers {
        worker.join().unwrap();
    }
    assert!(
        observed_new.load(Ordering::Acquire),
        "new route was never observed"
    );
    assert_eq!(
        failures.load(Ordering::Acquire),
        0,
        "reload interrupted DNS traffic"
    );
    assert!(completed.load(Ordering::Acquire) >= 4);
    assert!(peer_b.count() > 0);

    let peer_b_after_warm = peer_b.count();
    assert_eq!(
        exchange(&client, daemon.addr, 53000).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(
        peer_b.count(),
        peer_b_after_warm,
        "warm new-generation answer reached the peer"
    );

    daemon.reload();
    daemon.event("tdnsd: forwarding unchanged generation=2");
    assert_eq!(
        exchange(&client, daemon.addr, 53001).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(
        peer_b.count(),
        peer_b_after_warm,
        "unchanged reload discarded warm cache"
    );

    fs::write(&config, b"{ invalid forwarding JSON").unwrap();
    daemon.reload();
    daemon.event("tdnsd: forwarding reload failed:");
    assert_eq!(
        exchange(&client, daemon.addr, 53002).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(
        peer_b.count(),
        peer_b_after_warm,
        "invalid reload replaced live policy"
    );

    fs::write(&config, vec![b' '; (128 * 1024) + 1]).unwrap();
    daemon.reload();
    daemon.event("tdnsd: forwarding reload failed:");
    assert_eq!(
        exchange(&client, daemon.addr, 53003).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(
        peer_b.count(),
        peer_b_after_warm,
        "oversized reload replaced live policy"
    );

    let mut validating = forwarding_config(peer_a.addr, peer_b.addr, false);
    validating["forwarders"][1]["dnssecValidation"] = json!(true);
    replace_config(&config, &validating);
    daemon.reload();
    let event = daemon.event("tdnsd: forwarding reload failed:");
    assert!(event.contains("route requires DNSSEC validation that is not available"));
    assert_eq!(
        exchange(&client, daemon.addr, 53006).unwrap(),
        PEER_B_ANSWER
    );
    assert_eq!(
        peer_b.count(),
        peer_b_after_warm,
        "unsupported validation route replaced live policy"
    );

    let mut disabled = forwarding_config(peer_a.addr, peer_b.addr, false);
    disabled["enableForwarding"] = json!(false);
    replace_config(&config, &disabled);
    daemon.reload();
    daemon.event("tdnsd: forwarding published generation=3");
    let no_route = exchange_message(&client, daemon.addr, 53004).unwrap();
    assert_eq!(no_route.metadata.response_code, ResponseCode::ServFail);

    replace_config(&config, &forwarding_config(peer_a.addr, peer_b.addr, false));
    daemon.reload();
    daemon.event("tdnsd: forwarding published generation=4");
    assert_eq!(
        exchange(&client, daemon.addr, 53005).unwrap(),
        PEER_B_ANSWER
    );
}
