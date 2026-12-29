//! S05-FORWARD-003: peer receipts and resource snapshots across caller and route retirement.
use super::*;

use tdns_transport::{ClientAdmission, serve_doh2_with_admission};
use tokio::sync::oneshot;

const WAIT: Duration = Duration::from_secs(5);
const OLD: A = A::new(192, 0, 2, 45);
const NEW: A = A::new(192, 0, 2, 46);

struct Pending {
    source: SocketAddr,
    query: Message,
    response: oneshot::Sender<Vec<u8>>,
}

impl Pending {
    fn answer(self, address: A) {
        let mut reply = Message::response(0, OpCode::Query);
        reply.queries.clone_from(&self.query.queries);
        reply.metadata.recursion_desired = true;
        reply.metadata.recursion_available = true;
        reply.add_answer(Record::from_rdata(
            self.query.queries[0].name.clone(),
            60,
            RData::A(address),
        ));
        self.response.send(reply.to_vec().unwrap()).unwrap();
    }
}

struct Peer {
    address: SocketAddr,
    ca: String,
    observed: mpsc::Receiver<Pending>,
    admission: ClientAdmission,
    shutdown: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Peer {
    fn start() -> Self {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let ca = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der()),
        );
        let identity = TlsIdentity::from_der(
            vec![pair.cert.der().clone()],
            PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
        let limits = IngressLimits {
            frame_timeout: Duration::from_secs(2),
            request_timeout: WAIT,
            ..IngressLimits::default()
        };
        let admission = ClientAdmission::for_ingress(limits).unwrap();
        let server_admission = admission.clone();
        let (ready, readiness) = mpsc::channel();
        let (seen, observed) = mpsc::channel();
        let (shutdown, stop) = oneshot::channel();
        let worker = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    ready.send(listener.local_addr().unwrap()).unwrap();
                    serve_doh2_with_admission(
                        listener,
                        &identity,
                        limits,
                        server_admission,
                        move |request| {
                            let query = Message::from_vec(&request.payload).unwrap();
                            assert_eq!(query.metadata.id, 0);
                            assert_eq!(query.queries.len(), 1);
                            assert_eq!(
                                request.ingress.peer.ip(),
                                IpAddr::V4([127, 0, 0, 1].into())
                            );
                            let (response, receive) = oneshot::channel();
                            seen.send(Pending {
                                source: request.ingress.peer,
                                query,
                                response,
                            })
                            .unwrap();
                            async { receive.await.ok() }
                        },
                        async {
                            let _ = stop.await;
                        },
                    )
                    .await
                    .unwrap();
                });
        });
        Self {
            address: readiness.recv_timeout(WAIT).unwrap(),
            ca,
            observed,
            admission,
            shutdown: Some(shutdown),
            worker: Some(worker),
        }
    }

    fn receive(&self, name: &str) -> Pending {
        let pending = self.observed.recv_timeout(WAIT).unwrap();
        assert_eq!(
            pending.query.queries[0].name,
            Name::from_ascii(name).unwrap()
        );
        pending
    }

    fn quiet(&self) {
        assert!(matches!(
            self.observed.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
    }

    fn closed(&self, admitted: u64) {
        let until = Instant::now() + WAIT;
        loop {
            let snapshot = self.admission.snapshot();
            assert_eq!(snapshot.connections.admitted, admitted);
            if snapshot.connections.active == 0 {
                assert_eq!(snapshot.streams.active, 0);
                assert_eq!(snapshot.resolver_waiters.active, 0);
                return;
            }
            assert!(
                Instant::now() < until,
                "peer retained connection: {snapshot:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result.unwrap();
            }
        }
    }
}

struct Running {
    daemon: Daemon,
    listener: SocketAddr,
    events: mpsc::Receiver<String>,
}

impl Running {
    fn start(config: &Path, ca: &Path, timeout_ms: &str, active: &str) -> Self {
        let mut child = Command::new(DAEMON)
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
                "--forwarder-doh-reuse",
                "--resolver-active",
                active,
                "--resolver-waiters",
                "4",
                "--dns-request-timeout-ms",
                timeout_ms,
                "--resource-report",
                "--forwarding-config",
            ])
            .arg(config)
            .arg("--forwarding-ca")
            .arg(ca)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let errors = child.stderr.take().unwrap();
        let (event, events) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(errors).lines().map_while(Result::ok) {
                if event.send(line).is_err() {
                    break;
                }
            }
        });
        let (daemon, listener) = wait_for_dns(child);
        Self {
            daemon,
            listener,
            events,
        }
    }

    fn signal(&self, signal: &str) {
        assert!(
            Command::new("kill")
                .args([signal, &self.daemon.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    fn event(&self, prefix: &str) -> String {
        let until = Instant::now() + WAIT;
        loop {
            let line = self
                .events
                .recv_timeout(until.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|error| panic!("missing daemon event {prefix}: {error}"));
            if line.starts_with(prefix) {
                return line;
            }
        }
    }

    fn sample(&self, fields: &[(&str, usize)]) {
        let until = Instant::now() + WAIT;
        loop {
            self.signal("-USR1");
            let report = self.event("forwarder_resource_budget version=3 ");
            if fields.iter().all(|(key, value)| {
                let expected = format!("{key}={value}");
                report
                    .split_ascii_whitespace()
                    .any(|token| token == expected)
            }) {
                return;
            }
            assert!(
                Instant::now() < until,
                "resource state not reached: {report}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn stop(mut self) {
        stop(&mut self.daemon);
        let phase = self.event("resource_budget version=3 ");
        assert!(
            phase
                .split_ascii_whitespace()
                .any(|token| token == "phase=shutdown")
        );
        let report = self.event("forwarder_resource_budget version=3 ");
        assert!(
            report
                .split_ascii_whitespace()
                .any(|token| token == "quiescent=true")
        );
    }
}

fn config(path: &Path, peer: &Peer) {
    std::fs::write(
        path,
        serde_json::json!({
            "networkGroupMap": {"127.0.0.1/32":"one"},
            "forwarders": [{"name":"peer","forwarderProtocol":"Https","dnssecValidation":false,
                "forwarderAddresses":[format!("https://localhost:{}/dns-query ({})", peer.address.port(), peer.address)],
                "connectionPool":{"maxConnections":1,"maxIdle":1,"idleTimeoutMs":10000,"maxAgeMs":60000}}],
            "groups": [{"name":"one","forwardings":[{"domains":["*.lifecycle.example"],"forwarders":["peer"]}]}]
        }).to_string(),
    )
    .unwrap();
}

fn query(id: u16, name: &str) -> Message {
    let mut query = Message::new(id, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    query.set_edns(Edns::new());
    query
}

fn udp() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
}

fn receive(client: &UdpSocket, listener: SocketAddr, expected: &Message, address: A) {
    let mut bytes = [0; 4096];
    let (size, source) = client.recv_from(&mut bytes).unwrap();
    assert_eq!(source, listener);
    check_reply(
        Message::from_vec(&bytes[..size]).unwrap(),
        expected,
        address,
        59..=60,
    );
}

fn check_reply(reply: Message, expected: &Message, address: A, ttl: std::ops::RangeInclusive<u32>) {
    assert_eq!(reply.metadata.id, expected.metadata.id);
    assert_eq!(
        reply.metadata.response_code,
        ResponseCode::NoError,
        "id={} name={} EDE={:?}",
        expected.metadata.id,
        expected.queries[0].name,
        ede_details(&reply)
    );
    assert!(reply.metadata.recursion_desired && reply.metadata.recursion_available);
    assert!(!reply.metadata.authentic_data && !reply.metadata.truncation);
    assert_eq!(reply.queries, expected.queries);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(reply.answers[0].name, expected.queries[0].name);
    assert_eq!(reply.answers[0].data, RData::A(address));
    assert!(ttl.contains(&reply.answers[0].ttl));
    assert!(reply.authorities.is_empty() && reply.additionals.is_empty());
    assert!(ede_details(&reply).is_empty());
}

fn send(client: &UdpSocket, daemon: &Running, query: &Message) {
    client
        .send_to(&query.to_vec().unwrap(), daemon.listener)
        .unwrap();
}

fn tcp(daemon: &Running, query: &Message) -> TcpStream {
    let mut client = TcpStream::connect_timeout(&daemon.listener, WAIT).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let wire = query.to_vec().unwrap();
    client
        .write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
        .unwrap();
    client.write_all(&wire).unwrap();
    client
}

#[test]
fn s05_forward_003_doh_daemon_detached_tcp_caller_keeps_shared_work() {
    let peer = Peer::start();
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, &peer);
    std::fs::write(&ca, &peer.ca).unwrap();
    let daemon = Running::start(&path, &ca, "1000", "1");
    let client = udp();
    let prime = query(34001, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    let pending = peer.receive("prime.lifecycle.example.");
    let connection = pending.source;
    pending.answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);

    let held = query(34002, "held.lifecycle.example.");
    let tcp = tcp(&daemon, &held);
    let pending = peer.receive("held.lifecycle.example.");
    assert_eq!(pending.source, connection);
    tcp.shutdown(std::net::Shutdown::Both).unwrap();
    drop(tcp);
    // Observe waiter retirement, including the listener deadline, independently
    // of the admitted worker's right to complete and publish its result.
    daemon.sample(&[
        ("waiters_in_use", 0),
        ("active_in_use", 1),
        ("single_flights", 1),
    ]);
    peer.quiet();
    let joined = query(34003, "held.lifecycle.example.");
    send(&client, &daemon, &joined);
    daemon.sample(&[
        ("waiters_in_use", 1),
        ("active_in_use", 1),
        ("single_flights", 1),
    ]);
    peer.quiet();
    pending.answer(OLD);
    receive(&client, daemon.listener, &joined, OLD);
    daemon.sample(&[
        ("waiters_in_use", 0),
        ("active_in_use", 0),
        ("single_flights", 0),
    ]);
    let warm = query(34004, "held.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, OLD);
    peer.quiet();

    let next = query(34005, "next.lifecycle.example.");
    send(&client, &daemon, &next);
    let pending = peer.receive("next.lifecycle.example.");
    assert_eq!(pending.source, connection);
    pending.answer(OLD);
    receive(&client, daemon.listener, &next, OLD);
    daemon.stop();
    peer.closed(1);
    peer.quiet();
}

#[test]
fn s05_forward_003_doh_daemon_reconnects_after_peer_idle_close() {
    let peer = Peer::start();
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, &peer);
    std::fs::write(&ca, &peer.ca).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "1");
    let client = udp();
    let prime = query(34101, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    peer.receive("prime.lifecycle.example.").answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);
    let cached_at = Instant::now();
    peer.closed(1);
    peer.quiet();

    let next = query(34102, "next.lifecycle.example.");
    send(&client, &daemon, &next);
    peer.receive("next.lifecycle.example.").answer(OLD);
    receive(&client, daemon.listener, &next, OLD);
    assert_eq!(peer.admission.snapshot().connections.admitted, 2);
    let warm = query(34103, "prime.lifecycle.example.");
    send(&client, &daemon, &warm);
    // Two seconds passed while the peer's idle timer retired the old session.
    let mut packet = [0; 4096];
    let (size, source) = client.recv_from(&mut packet).unwrap();
    assert_eq!(source, daemon.listener);
    let reply = Message::from_vec(&packet[..size]).unwrap();
    let elapsed = u32::try_from(cached_at.elapsed().as_secs()).unwrap();
    let remaining = 60_u32.saturating_sub(elapsed);
    check_reply(
        reply,
        &warm,
        OLD,
        remaining.saturating_sub(1)..=remaining.saturating_add(1).min(59),
    );
    peer.quiet();
    daemon.stop();
    peer.closed(2);
    peer.quiet();
}

#[test]
fn s05_forward_003_doh_daemon_reload_isolates_a_held_old_generation() {
    let old = Peer::start();
    let new = Peer::start();
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, &old);
    std::fs::write(&ca, format!("{}{}", old.ca, new.ca)).unwrap();
    let daemon = Running::start(&path, &ca, "3000", "2");
    let client = udp();
    let prime = query(34201, "prime.lifecycle.example.");
    send(&client, &daemon, &prime);
    let pending = old.receive("prime.lifecycle.example.");
    let connection = pending.source;
    pending.answer(OLD);
    receive(&client, daemon.listener, &prime, OLD);

    let held = query(34202, "held.lifecycle.example.");
    let mut tcp = tcp(&daemon, &held);
    let pending = old.receive("held.lifecycle.example.");
    assert_eq!(pending.source, connection);
    config(&path, &new);
    daemon.signal("-HUP");
    daemon.event("tdnsd: forwarding published generation=2");

    let current = query(34203, "held.lifecycle.example.");
    send(&client, &daemon, &current);
    let replacement = new.receive("held.lifecycle.example.");
    let new_connection = replacement.source;
    daemon.sample(&[("active_in_use", 2), ("single_flights", 2)]);
    replacement.answer(NEW);
    receive(&client, daemon.listener, &current, NEW);
    pending.answer(OLD);
    let mut length = [0; 2];
    tcp.read_exact(&mut length).unwrap();
    let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
    tcp.read_exact(&mut packet).unwrap();
    check_reply(Message::from_vec(&packet).unwrap(), &held, OLD, 59..=60);
    drop(tcp);

    let warm = query(34204, "held.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, NEW);
    old.quiet();
    new.quiet();
    let replaced = query(34205, "prime.lifecycle.example.");
    send(&client, &daemon, &replaced);
    let replacement = new.receive("prime.lifecycle.example.");
    assert_eq!(replacement.source, new_connection);
    replacement.answer(NEW);
    receive(&client, daemon.listener, &replaced, NEW);
    daemon.stop();
    old.closed(1);
    new.closed(1);
    old.quiet();
    new.quiet();
}

#[test]
fn s05_forward_003_doh_daemon_reload_keeps_queued_work_after_caller_expiry() {
    let old = Peer::start();
    let new = Peer::start();
    let scratch = Scratch::new();
    let path = scratch.0.join("forwarding.json");
    let ca = scratch.0.join("ca.pem");
    config(&path, &old);
    std::fs::write(&ca, format!("{}{}", old.ca, new.ca)).unwrap();
    let daemon = Running::start(&path, &ca, "1000", "1");
    let client = udp();
    let held = query(34301, "held.lifecycle.example.");
    let tcp = tcp(&daemon, &held);
    let pending = old.receive("held.lifecycle.example.");
    tcp.shutdown(std::net::Shutdown::Both).unwrap();
    drop(tcp);
    daemon.sample(&[("active_in_use", 1), ("waiters_in_use", 0)]);
    config(&path, &new);
    daemon.signal("-HUP");
    daemon.event("tdnsd: forwarding published generation=2");

    let queued = query(34302, "held.lifecycle.example.");
    send(&client, &daemon, &queued);
    daemon.sample(&[
        ("active_in_use", 1),
        ("queued_in_use", 1),
        ("single_flights", 2),
    ]);
    let mut packet = [0; 4096];
    let (size, source) = client.recv_from(&mut packet).unwrap();
    assert_eq!(source, daemon.listener);
    let expired = Message::from_vec(&packet[..size]).unwrap();
    assert_eq!(expired.metadata.id, queued.metadata.id);
    assert_eq!(expired.queries, queued.queries);
    assert_eq!(expired.metadata.response_code, ResponseCode::ServFail);
    assert!(expired.answers.is_empty());
    assert_eq!(
        ede_details(&expired),
        vec![(0, "Waiting for resolver. Please try again.".to_owned())]
    );
    daemon.sample(&[
        ("active_in_use", 1),
        ("queued_in_use", 1),
        ("waiters_in_use", 0),
        ("single_flights", 2),
    ]);
    new.quiet();
    pending.answer(OLD);
    let replacement = new.receive("held.lifecycle.example.");
    let rejoined = query(34303, "held.lifecycle.example.");
    send(&client, &daemon, &rejoined);
    daemon.sample(&[
        ("active_in_use", 1),
        ("queued_in_use", 0),
        ("waiters_in_use", 1),
        ("single_flights", 1),
    ]);
    new.quiet();
    replacement.answer(NEW);
    receive(&client, daemon.listener, &rejoined, NEW);
    let warm = query(34304, "held.lifecycle.example.");
    send(&client, &daemon, &warm);
    receive(&client, daemon.listener, &warm, NEW);
    old.quiet();
    new.quiet();
    daemon.stop();
    old.closed(1);
    new.closed(1);
    old.quiet();
    new.quiet();
}
