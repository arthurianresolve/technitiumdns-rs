use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// A one-second shared wait reserves 250 ms for listener reply processing.
fn assert_one_second_shared_deadline(started: Instant) {
    let elapsed_ms = started.elapsed().as_millis();
    assert!(
        (600..=1300).contains(&elapsed_ms),
        "one-second encrypted shared wait completed at {elapsed_ms} ms"
    );
}

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");

struct Daemon(Child);

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn s05_sharing_001_udp_timeout_preserves_joined_dot_caller() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-sharing-dot-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-sharing-dot-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    assert_eq!(inputs["client_timeout_ms"], 1000);
    assert_eq!(reference["provenance"]["second_transport"], "dot");
    assert_eq!(expected["peer_requests_before_release"], 1);
    assert_eq!(expected["peer_requests_after_release"], 0);

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, dns, dot, certificate) =
        start_with_identity(peer.local_addr().unwrap(), "dot");
    let mut tls = connect_dot(dot, certificate);

    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    first
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut query = Message::new(
        inputs["first_id"].as_u64().unwrap() as u16,
        MessageType::Query,
        OpCode::Query,
    );
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii(format!("{}.", inputs["name"].as_str().unwrap())).unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
    query.set_edns(edns);
    let first_at = Instant::now();
    first.send_to(&query.to_vec().unwrap(), dns).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.queries, query.queries);

    thread::sleep(Duration::from_millis(
        inputs["join_delay_ms"].as_u64().unwrap(),
    ));
    query.metadata.id += 1;
    let second_at = Instant::now();
    let wire = query.to_vec().unwrap();
    tls.write_all(&(wire.len() as u16).to_be_bytes()).unwrap();
    tls.write_all(&wire).unwrap();
    tls.flush().unwrap();
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let timed_out = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        timed_out.metadata.id,
        expected["first"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(timed_out.metadata.response_code, ResponseCode::ServFail);
    assert!(timed_out.answers.is_empty());
    let Some(EdnsOption::Unknown(15, ede)) = timed_out
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
    else {
        panic!("UDP caller wait timeout lost EDE");
    };
    assert_eq!(
        u64::from(u16::from_be_bytes([ede[0], ede[1]])),
        expected["first"]["ede"][0]["code"]
    );
    assert_eq!(
        std::str::from_utf8(&ede[2..]).unwrap(),
        expected["first"]["ede"][0]["text"]
    );
    assert_one_second_shared_deadline(first_at);
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["address"].as_str().unwrap().parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let mut prefix = [0; 2];
    tls.read_exact(&mut prefix).unwrap();
    let mut frame = vec![0; usize::from(u16::from_be_bytes(prefix))];
    tls.read_exact(&mut frame).unwrap();
    let second = Message::from_vec(&frame).unwrap();
    assert_eq!(
        second.metadata.id,
        expected["second"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(second.metadata.response_code, ResponseCode::NoError);
    assert_eq!(second.answers[0].data, answer.answers[0].data);
    assert_eq!(
        second.answers[0].ttl,
        inputs["ttl"].as_u64().unwrap() as u32
    );
    assert!(
        second
            .edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
            .is_none()
    );
    assert!(second_at.elapsed() < Duration::from_millis(1200));

    query.metadata.id += 1;
    first.send_to(&query.to_vec().unwrap(), dns).unwrap();
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        warm.metadata.id,
        expected["warm"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(warm.answers[0].data, answer.answers[0].data);
    assert_eq!(warm.answers[0].ttl, inputs["ttl"].as_u64().unwrap() as u32);
    assert!(
        warm.edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
            .is_none()
    );
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    stop(&mut daemon);
}

#[test]
fn s05_sharing_002_dot_disconnect_preserves_joined_udp_caller() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-shared-disconnect-dot-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-shared-disconnect-dot-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    assert_eq!(inputs["client_timeout_ms"], 1000);
    assert_eq!(reference["provenance"]["first_transport"], "dot");
    assert_eq!(expected["peer_requests_before_release"], 1);
    assert_eq!(expected["peer_requests_after_release"], 0);

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, dns, dot, certificate) =
        start_with_identity(peer.local_addr().unwrap(), "dot");
    let mut tls = connect_dot(dot, certificate);
    let mut query = Message::new(
        inputs["first_id"].as_u64().unwrap() as u16,
        MessageType::Query,
        OpCode::Query,
    );
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii(format!("{}.", inputs["name"].as_str().unwrap())).unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
    query.set_edns(edns);
    let wire = query.to_vec().unwrap();
    tls.write_all(&(wire.len() as u16).to_be_bytes()).unwrap();
    tls.write_all(&wire).unwrap();
    tls.flush().unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.queries, query.queries);

    let survivor = UdpSocket::bind("127.0.0.1:0").unwrap();
    survivor
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    query.metadata.id += 1;
    let survivor_at = Instant::now();
    survivor.send_to(&query.to_vec().unwrap(), dns).unwrap();
    thread::sleep(Duration::from_millis(
        inputs["join_delay_ms"].as_u64().unwrap(),
    ));
    tls.sock.shutdown(Shutdown::Both).unwrap();
    drop(tls);
    thread::sleep(Duration::from_millis(
        inputs["disconnect_observation_ms"].as_u64().unwrap(),
    ));
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["address"].as_str().unwrap().parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let (size, _) = survivor.recv_from(&mut buffer).unwrap();
    let survived = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        survived.metadata.id,
        expected["survivor"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(survived.metadata.response_code, ResponseCode::NoError);
    assert_eq!(survived.answers[0].data, answer.answers[0].data);
    assert_eq!(
        survived.answers[0].ttl,
        inputs["ttl"].as_u64().unwrap() as u32
    );
    assert!(
        survived
            .edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
            .is_none()
    );
    assert!(survivor_at.elapsed() < Duration::from_secs(1));

    query.metadata.id += 1;
    survivor.send_to(&query.to_vec().unwrap(), dns).unwrap();
    let (size, _) = survivor.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        warm.metadata.id,
        expected["warm"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(warm.metadata.response_code, ResponseCode::NoError);
    assert_eq!(warm.answers[0].data, answer.answers[0].data);
    assert_eq!(warm.answers[0].ttl, inputs["ttl"].as_u64().unwrap() as u32);
    assert!(
        warm.edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
            .is_none()
    );
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    stop(&mut daemon);
}

#[test]
fn s05_sharing_001_udp_timeout_preserves_joined_doh2_caller() {
    let inputs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-sharing-doh2-inputs.json"
    ))
    .unwrap();
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-sharing-doh2-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0];
    assert_eq!(inputs["client_timeout_ms"], 1000);
    assert_eq!(reference["provenance"]["second_transport"], "doh2");
    assert_eq!(expected["peer_requests_before_release"], 1);
    assert_eq!(expected["peer_requests_after_release"], 0);

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut daemon, dns, doh2, certificate) =
        start_with_identity(peer.local_addr().unwrap(), "doh2");
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    first
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut query = Message::new(
        inputs["first_id"].as_u64().unwrap() as u16,
        MessageType::Query,
        OpCode::Query,
    );
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii(format!("{}.", inputs["name"].as_str().unwrap())).unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(inputs["udp_limit"].as_u64().unwrap() as u16);
    query.set_edns(edns);
    let first_at = Instant::now();
    first.send_to(&query.to_vec().unwrap(), dns).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(upstream.queries, query.queries);

    thread::sleep(Duration::from_millis(
        inputs["join_delay_ms"].as_u64().unwrap(),
    ));
    query.metadata.id += 1;
    let second_at = Instant::now();
    let wire = query.to_vec().unwrap();
    let (sender, receiver) = mpsc::channel();
    let http = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let response = runtime.block_on(async {
            let client = reqwest::Client::builder()
                .no_proxy()
                .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap();
            let response = client
                .post(format!("https://localhost:{}/dns-query", doh2.port()))
                .version(reqwest::Version::HTTP_2)
                .header(reqwest::header::ACCEPT, "application/dns-message")
                .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
                .body(wire)
                .send()
                .await
                .unwrap();
            assert_eq!(response.version(), reqwest::Version::HTTP_2);
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .unwrap(),
                "application/dns-message"
            );
            response.bytes().await.unwrap().to_vec()
        });
        sender.send(response).unwrap();
    });

    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let timed_out = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        timed_out.metadata.id,
        expected["first"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(timed_out.metadata.response_code, ResponseCode::ServFail);
    assert!(timed_out.answers.is_empty());
    let Some(EdnsOption::Unknown(15, ede)) = timed_out
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
    else {
        panic!("UDP caller wait timeout lost EDE");
    };
    assert_eq!(
        u64::from(u16::from_be_bytes([ede[0], ede[1]])),
        expected["first"]["ede"][0]["code"]
    );
    assert_eq!(
        std::str::from_utf8(&ede[2..]).unwrap(),
        expected["first"]["ede"][0]["text"]
    );
    assert_one_second_shared_deadline(first_at);
    peer.set_read_timeout(Some(Duration::from_millis(
        inputs["observation_ms"].as_u64().unwrap(),
    )))
    .unwrap();
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );

    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        inputs["ttl"].as_u64().unwrap() as u32,
        RData::A(A(inputs["address"].as_str().unwrap().parse().unwrap())),
    ));
    peer.send_to(&answer.to_vec().unwrap(), source).unwrap();
    let second =
        Message::from_vec(&receiver.recv_timeout(Duration::from_secs(3)).unwrap()).unwrap();
    http.join().unwrap();
    assert_eq!(
        second.metadata.id,
        expected["second"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(second.metadata.response_code, ResponseCode::NoError);
    assert_eq!(second.answers[0].data, answer.answers[0].data);
    assert_eq!(
        second.answers[0].ttl,
        inputs["ttl"].as_u64().unwrap() as u32
    );
    assert!(
        second
            .edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
            .is_none()
    );
    assert!(second_at.elapsed() < Duration::from_millis(1200));

    query.metadata.id += 1;
    first.send_to(&query.to_vec().unwrap(), dns).unwrap();
    let (size, _) = first.recv_from(&mut buffer).unwrap();
    let warm = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        warm.metadata.id,
        expected["warm"]["id"].as_u64().unwrap() as u16
    );
    assert_eq!(warm.answers[0].data, answer.answers[0].data);
    assert_eq!(warm.answers[0].ttl, inputs["ttl"].as_u64().unwrap() as u32);
    assert!(
        warm.edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
            .is_none()
    );
    assert!(
        matches!(peer.recv_from(&mut buffer), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    stop(&mut daemon);
}

fn start_with_identity(
    peer: SocketAddr,
    transport: &str,
) -> (Daemon, SocketAddr, SocketAddr, CertificateDer<'static>) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let path = std::env::temp_dir().join(format!(
        "tdnsd-sharing-encrypted-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    std::fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let cert_path = scratch.0.join("server.pem");
    let key_path = scratch.0.join("server.key");
    std::fs::write(
        &cert_path,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(certificate.cert.der().as_ref())
        ),
    )
    .unwrap();
    std::fs::write(
        &key_path,
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(certificate.signing_key.serialize_der())
        ),
    )
    .unwrap();
    let (daemon, dns, dot) = start(peer, &cert_path, &key_path, transport);
    drop(scratch);
    (daemon, dns, dot, certificate.cert.der().clone())
}

fn connect_dot(
    dot: SocketAddr,
    certificate: CertificateDer<'static>,
) -> StreamOwned<ClientConnection, TcpStream> {
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect_timeout(&dot, Duration::from_secs(2)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let connection =
        ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    let mut tls = StreamOwned::new(connection, tcp);
    tls.flush().unwrap();
    tls
}

fn start(
    peer: SocketAddr,
    cert: &PathBuf,
    key: &PathBuf,
    transport: &str,
) -> (Daemon, SocketAddr, SocketAddr) {
    let (listener_arg, listener_name) = match transport {
        "dot" => ("--dot-listen", "DoT listening on "),
        "doh2" => ("--doh2-listen", "DoH2 listening on "),
        _ => panic!("unsupported encrypted test transport"),
    };
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            listener_arg,
            "127.0.0.1:0",
            "--upstream-udp",
            &peer.to_string(),
            "--dns-request-timeout-ms",
            "1000",
            "--tls-cert",
        ])
        .arg(cert)
        .arg("--tls-key")
        .arg(key)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);
    let stdout = daemon.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let lines: Vec<_> = BufReader::new(stdout)
            .lines()
            .take(3)
            .map(Result::unwrap)
            .collect();
        let _ = sender.send(lines);
    });
    let lines = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    let address = |prefix: &str| {
        lines
            .iter()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap()
            .parse()
            .unwrap()
    };
    (daemon, address("DNS listening on "), address(listener_name))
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
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
}
