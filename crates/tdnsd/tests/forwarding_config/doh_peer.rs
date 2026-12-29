//! Controlled DoH peer, daemon and reply assertions for S05-FORWARD-003.
use super::*;

use tdns_transport::{ClientAdmission, serve_doh2_with_admission};
use tokio::sync::oneshot;

pub(super) const WAIT: Duration = Duration::from_secs(5);
pub(super) const OLD: A = A::new(192, 0, 2, 45);
pub(super) const NEW: A = A::new(192, 0, 2, 46);

pub(super) struct Pending {
    pub(super) source: SocketAddr,
    query: Message,
    response: oneshot::Sender<Vec<u8>>,
}

impl Pending {
    pub(super) fn answer(self, address: A) {
        self.response
            .send(answer_wire(&self.query, address))
            .unwrap();
    }
}

pub(super) fn answer_wire(query: &Message, address: A) -> Vec<u8> {
    let mut reply = Message::response(0, OpCode::Query);
    reply.queries.clone_from(&query.queries);
    reply.metadata.recursion_desired = true;
    reply.metadata.recursion_available = true;
    reply.add_answer(Record::from_rdata(
        query.queries[0].name.clone(),
        60,
        RData::A(address),
    ));
    reply.to_vec().unwrap()
}

pub(super) struct Peer {
    pub(super) address: SocketAddr,
    pub(super) ca: String,
    observed: mpsc::Receiver<Pending>,
    pub(super) admission: ClientAdmission,
    shutdown: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Peer {
    pub(super) fn start() -> Self {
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

    pub(super) fn receive(&self, name: &str) -> Pending {
        let pending = self.observed.recv_timeout(WAIT).unwrap();
        assert_eq!(
            pending.query.queries[0].name,
            Name::from_ascii(name).unwrap()
        );
        pending
    }

    pub(super) fn quiet(&self) {
        assert!(matches!(
            self.observed.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
    }

    pub(super) fn closed(&self, admitted: u64) {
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

pub(super) struct Running {
    daemon: Daemon,
    pub(super) listener: SocketAddr,
    events: mpsc::Receiver<String>,
    resource_prefix: &'static str,
}

impl Running {
    pub(super) fn start(config: &Path, ca: &Path, timeout_ms: &str, active: &str) -> Self {
        let mut command = Command::new(DAEMON);
        command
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
            .arg(ca);
        Self::spawn(command, "forwarder_resource_budget version=3 ")
    }

    #[cfg(target_os = "linux")]
    pub(super) fn start_native(config: &Path, ca: &Path, authority: Option<&Path>) -> Self {
        let mut command = Command::new(DAEMON);
        command
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
                "--dns-request-timeout-ms",
                "3000",
                "--resource-report",
                "--resolver-config",
            ])
            .arg(config)
            .env("SSL_CERT_FILE", ca);
        if let Some(authority) = authority {
            command.arg("--authority-config").arg(authority);
        }
        Self::spawn(command, "native_resource_budget version=4 ")
    }

    fn spawn(mut command: Command, resource_prefix: &'static str) -> Self {
        let mut child = command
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
            resource_prefix,
        }
    }

    pub(super) fn signal(&self, signal: &str) {
        assert!(
            Command::new("kill")
                .args([signal, &self.daemon.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    pub(super) fn event(&self, prefix: &str) -> String {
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

    pub(super) fn sample(&self, fields: &[(&str, usize)]) {
        self.sample_report(self.resource_prefix, fields);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn sample_sockets(&self, fields: &[(&str, usize)]) {
        self.sample_report("native_socket_ownership version=1 ", fields);
    }

    fn sample_report(&self, prefix: &str, fields: &[(&str, usize)]) {
        let until = Instant::now() + WAIT;
        loop {
            self.signal("-USR1");
            let report = self.event(prefix);
            // Finish this signal's report before requesting another sample.
            self.event("process_descriptors version=1 ");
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

    pub(super) fn stop(mut self) {
        stop(&mut self.daemon);
        // A signal sample may still be queued when the daemon exits. Bind the
        // following ownership records to the shutdown phase explicitly.
        loop {
            let phase = self.event("resource_budget version=3 ");
            if phase
                .split_ascii_whitespace()
                .any(|token| token == "phase=shutdown")
            {
                break;
            }
        }
        let report = self.event(self.resource_prefix);
        assert!(
            report
                .split_ascii_whitespace()
                .any(|token| token == "quiescent=true")
        );
        if self.resource_prefix == "native_resource_budget version=4 " {
            let sockets = self.event("native_socket_ownership version=1 ");
            assert!(
                sockets
                    .split_ascii_whitespace()
                    .any(|token| token == "quiescent=true")
            );
        }
    }
}

pub(super) fn config(path: &Path, address: SocketAddr) {
    std::fs::write(
        path,
        serde_json::json!({
            "networkGroupMap": {"127.0.0.1/32":"one"},
            "forwarders": [{"name":"peer","forwarderProtocol":"Https","dnssecValidation":false,
                "forwarderAddresses":[format!("https://localhost:{}/dns-query ({})", address.port(), address)],
                "connectionPool":{"maxConnections":1,"maxIdle":1,"idleTimeoutMs":10000,"maxAgeMs":60000}}],
            "groups": [{"name":"one","forwardings":[{"domains":["*.lifecycle.example"],"forwarders":["peer"]}]}]
        }).to_string(),
    )
    .unwrap();
}

pub(super) fn query(id: u16, name: &str) -> Message {
    let mut query = Message::new(id, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    query.set_edns(Edns::new());
    query
}

pub(super) fn udp() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
}

/// Receive on a private blocking fixture socket without extending its deadline.
/// A final nonblocking read observes queued data even if the last signal used
/// the remaining budget. Restore the caller's timeout before returning.
pub(super) fn recv_for(
    client: &UdpSocket,
    packet: &mut [u8],
    budget: Duration,
) -> std::io::Result<(usize, SocketAddr)> {
    let previous = client.read_timeout()?;
    let deadline = Instant::now() + budget;
    let received = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let received = if remaining.is_zero() {
            client.set_nonblocking(true)?;
            let received = client.recv_from(packet);
            client.set_nonblocking(false)?;
            received
        } else {
            client.set_read_timeout(Some(remaining))?;
            client.recv_from(packet)
        };
        match received {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            received => break received,
        }
    };
    client.set_read_timeout(previous)?;
    received
}

pub(super) fn receive(client: &UdpSocket, listener: SocketAddr, expected: &Message, address: A) {
    let mut bytes = [0; 4096];
    let (size, source) = recv_for(client, &mut bytes, WAIT).unwrap();
    assert_eq!(source, listener);
    check_reply(
        Message::from_vec(&bytes[..size]).unwrap(),
        expected,
        address,
        59..=60,
    );
}

pub(super) fn check_reply(
    reply: Message,
    expected: &Message,
    address: A,
    ttl: std::ops::RangeInclusive<u32>,
) {
    assert_eq!(reply.metadata.id, expected.metadata.id);
    assert_eq!(reply.metadata.message_type, MessageType::Response);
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

pub(super) fn send(client: &UdpSocket, daemon: &Running, query: &Message) {
    client
        .send_to(&query.to_vec().unwrap(), daemon.listener)
        .unwrap();
}

pub(super) fn tcp(daemon: &Running, query: &Message) -> TcpStream {
    let mut client = TcpStream::connect_timeout(&daemon.listener, WAIT).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let wire = query.to_vec().unwrap();
    client
        .write_all(&u16::try_from(wire.len()).unwrap().to_be_bytes())
        .unwrap();
    client.write_all(&wire).unwrap();
    client
}

pub(super) fn failure(client: &UdpSocket, daemon: &Running, expected: &Message) -> Message {
    let mut packet = [0; 4096];
    let (size, source) = recv_for(client, &mut packet, WAIT).unwrap();
    assert_eq!(source, daemon.listener);
    let reply = Message::from_vec(&packet[..size]).unwrap();
    assert_eq!(reply.metadata.id, expected.metadata.id);
    assert_eq!(reply.queries, expected.queries);
    assert_eq!(reply.metadata.message_type, MessageType::Response);
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(
        reply.metadata.recursion_desired,
        expected.metadata.recursion_desired
    );
    assert!(reply.metadata.recursion_available);
    assert!(!reply.metadata.authentic_data && !reply.metadata.truncation);
    assert!(
        reply.answers.is_empty() && reply.authorities.is_empty() && reply.additionals.is_empty()
    );
    reply
}

pub(super) fn no_reply(client: &UdpSocket) {
    let mut packet = [0; 4096];
    let received = recv_for(client, &mut packet, Duration::from_millis(50));
    assert!(
        matches!(&received, Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
        "unexpected receive while HTTP response is incomplete: {received:?}; DNS={:?}",
        received
            .as_ref()
            .ok()
            .map(|(size, _)| Message::from_vec(&packet[..*size])),
    );
}
