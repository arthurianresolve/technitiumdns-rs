//! Native encrypted ECS forwarding regressions.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rustls::pki_types::PrivateKeyDer;

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "tdns-native-dot-ecs-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn start_daemon(config: &PathBuf, certificate: &PathBuf) -> (Daemon, SocketAddr) {
    let mut daemon = Daemon(
        Command::new(DAEMON)
            .args([
                "--admin-listen",
                "127.0.0.1:0",
                "--dns-listen",
                "127.0.0.1:0",
            ])
            .arg("--resolver-config")
            .arg(config)
            .env("SSL_CERT_FILE", certificate)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut reader = BufReader::new(daemon.0.stdout.take().unwrap());
    let mut line = String::new();
    let dns = loop {
        line.clear();
        if reader.read_line(&mut line).unwrap() == 0 {
            panic!("daemon exited before DNS listener readiness");
        }
        if let Some(address) = line.trim().strip_prefix("DNS listening on ") {
            break address.parse().unwrap();
        }
    };
    (daemon, dns)
}

fn send_query(socket: &UdpSocket, listener: SocketAddr, id: u16, address: Ipv4Addr) -> Message {
    let mut query = Message::new(id, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("ecs-dot.lab.example.").unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(address),
            32,
            0,
        )));
    query.set_edns(edns);
    socket.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let mut buffer = [0; 4096];
    let (size, source) = socket.recv_from(&mut buffer).unwrap();
    assert_eq!(source, listener);
    let response = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(response.metadata.id, id);
    assert_eq!(response.queries, query.queries);
    response
}

#[test]
fn s05_ecs_001_native_dot_forwarder_caps_source_and_reuses_warm_scope() {
    let scratch = Scratch::new();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_path = scratch.0.join("upstream-ca.pem");
    std::fs::write(
        &cert_path,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(cert.cert.der().as_ref()),
        ),
    )
    .unwrap();

    let identity = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let peer = listener.local_addr().unwrap();
    let (observed_tx, observed_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "DoT peer was not contacted");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("DoT peer accept failed: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        serve_dot(stream, identity, observed_tx);
    });

    let config = scratch.0.join("resolver.json");
    std::fs::write(
        &config,
        serde_json::json!({
            "views": [{"clients":"127.0.0.0/8", "default": {
                "mode":"tls", "address":peer, "tls_name":"localhost",
                "validate":false, "ecs":true
            }}],
            "limits":{"max_ecs_v4":24,"max_ecs_v6":56}
        })
        .to_string(),
    )
    .unwrap();
    let (daemon, dns) = start_daemon(&config, &cert_path);

    let client = UdpSocket::bind("127.0.0.31:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let cold = send_query(&client, dns, 0x5101, Ipv4Addr::new(198, 51, 100, 77));
    assert_eq!(
        cold.answers[0].data,
        RData::A(A("192.0.2.41".parse().unwrap()))
    );
    let cold_ecs = response_ecs(&cold);
    assert_eq!(cold_ecs.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)));
    assert_eq!(
        (cold_ecs.source_prefix(), cold_ecs.scope_prefix()),
        (32, 24)
    );

    let upstream = observed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(upstream.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)));
    assert_eq!((upstream.source_prefix(), upstream.scope_prefix()), (24, 0));

    let warm = send_query(&client, dns, 0x5102, Ipv4Addr::new(198, 51, 100, 99));
    assert_eq!(warm.answers[0].data, cold.answers[0].data);
    let warm_ecs = response_ecs(&warm);
    assert_eq!(warm_ecs.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)));
    assert_eq!(
        (warm_ecs.source_prefix(), warm_ecs.scope_prefix()),
        (32, 24)
    );
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));

    drop(daemon);
    server.join().unwrap();
}

fn response_ecs(message: &Message) -> ClientSubnet {
    let [EdnsOption::Subnet(subnet)] = message
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get_all(EdnsCode::Subnet)
        .as_slice()
    else {
        panic!("expected one ECS response option");
    };
    *subnet
}

fn serve_dot(
    stream: TcpStream,
    identity: rustls::ServerConfig,
    observed: mpsc::Sender<ClientSubnet>,
) {
    let connection = rustls::ServerConnection::new(Arc::new(identity)).unwrap();
    let mut tls = rustls::StreamOwned::new(connection, stream);
    loop {
        let mut length = [0; 2];
        if tls.read_exact(&mut length).is_err() {
            break;
        }
        let size = usize::from(u16::from_be_bytes(length));
        let mut wire = vec![0; size];
        if tls.read_exact(&mut wire).is_err() {
            break;
        }
        let request = Message::from_vec(&wire).unwrap();
        let query_ecs = request
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
            .unwrap();
        let EdnsOption::Subnet(query_ecs) = query_ecs else {
            panic!("expected outbound ECS");
        };
        observed.send(*query_ecs).unwrap();

        let mut response = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        response.queries.clone_from(&request.queries);
        response.add_answer(Record::from_rdata(
            request.queries[0].name().clone(),
            60,
            RData::A(A("192.0.2.41".parse().unwrap())),
        ));
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                query_ecs.addr(),
                query_ecs.source_prefix(),
                24,
            )));
        response.set_edns(edns);
        let bytes = response.to_vec().unwrap();
        tls.write_all(&(bytes.len() as u16).to_be_bytes()).unwrap();
        tls.write_all(&bytes).unwrap();
        tls.flush().unwrap();
    }
}
