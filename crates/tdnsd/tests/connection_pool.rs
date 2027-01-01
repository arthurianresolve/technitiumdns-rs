//! S03-POOL-LIFECYCLE-001: configuration reaches the real daemon's upstream pools.
#[path = "../../tdns-transport/tests/support/pool_peer.rs"]
mod pool_peer;

use std::io::{BufRead, BufReader, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{RData, rdata::A};
use pool_peer::{Event, Peer, Protocol};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const WINDOW: Duration = Duration::from_secs(3);
const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");

#[cfg(target_os = "linux")]
fn quic_report(daemon: &Daemon, lines: &std::sync::mpsc::Receiver<String>) -> String {
    assert!(
        Command::new("kill")
            .args(["-USR1", &daemon.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    loop {
        let line = lines.recv_timeout(WINDOW).unwrap();
        if line.starts_with("project_quic_socket_ownership version=1 phase=running ") {
            assert!(line.contains("native_quic_udp_sockets=unavailable"));
            assert!(line.contains("outbound_doh3_udp_sockets=unavailable"));
            return line;
        }
    }
}

#[cfg(target_os = "linux")]
fn owned_udp_ports(pid: u32) -> Vec<u16> {
    use std::collections::HashSet;
    let root = PathBuf::from(format!("/proc/{pid}"));
    let inodes: HashSet<_> = std::fs::read_dir(root.join("fd"))
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|target| {
            target
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')
                .map(str::to_owned)
        })
        .collect();
    let mut ports = vec![];
    for table in ["net/udp", "net/udp6"] {
        let content = std::fs::read_to_string(root.join(table)).unwrap();
        for line in content.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if inodes.contains(fields[9]) {
                ports.push(u16::from_str_radix(fields[1].split_once(':').unwrap().1, 16).unwrap());
            }
        }
    }
    ports.sort();
    ports
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn s01_resource_quic_001_daemon_doq_report_matches_owned_kernel_sockets() {
    let mut peer = Peer::start(Protocol::Doq, 1, true).await;
    let scratch = Scratch::new();
    scratch.config(
        &peer,
        Protocol::Doq,
        json!({"maxConnections":1,"maxIdle":1,"idleTimeoutMs":10000,"maxAgeMs":60000}),
    );
    let (daemon, lines) = Daemon::start_reporting(&scratch, true);
    let initial = quic_report(&daemon, &lines);
    assert!(initial.contains("managed_doq_udp_sockets=0"), "{initial}");
    assert_eq!(owned_udp_ports(daemon.0.id()), [daemon.1.port()]);
    let client = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    for id in 1..=3 {
        query(&client, &daemon, &mut peer, id).await;
        let report = quic_report(&daemon, &lines);
        assert!(report.contains("managed_doq_udp_sockets=1"), "{report}");
        assert!(report.contains("listener_doq_udp_sockets=0"), "{report}");
        assert!(report.contains("listener_doh3_udp_sockets=0"), "{report}");
        let ports = owned_udp_ports(daemon.0.id());
        assert_eq!(ports.len(), 2, "{ports:?}");
        assert!(ports.contains(&daemon.1.port()));
    }
    peer.event(Event::Accepted(1)).await;
    assert!(peer.events.try_recv().is_err());
    let ports = owned_udp_ports(daemon.0.id());
    daemon.stop();
    let shutdown = loop {
        let line = lines.recv_timeout(WINDOW).unwrap();
        if line.starts_with("project_quic_socket_ownership version=1 phase=shutdown ") {
            break line;
        }
    };
    // A shutdown sample may still include the endpoint's bounded draining period.
    assert!(
        shutdown.contains("managed_doq_udp_sockets=0")
            || shutdown.contains("managed_doq_udp_sockets=1"),
        "{shutdown}"
    );
    for port in ports {
        std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
    }
    peer.event(Event::Closed(1)).await;
    peer.finish().await;
}

#[cfg(target_os = "linux")]
#[test]
fn s01_resource_quic_001_daemon_reports_both_listener_protocols() {
    use base64::Engine as _;
    let scratch = Scratch::new();
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(identity.cert.der())
    );
    let key = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(identity.signing_key.serialize_der())
    );
    std::fs::write(scratch.0.join("cert.pem"), cert).unwrap();
    std::fs::write(scratch.0.join("key.pem"), key).unwrap();
    let mut command = Command::new(DAEMON);
    command
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
            "--doq-listen",
            "127.0.0.1:0",
            "--doh3-listen",
            "127.0.0.1:0",
            "--resource-report",
            "--tls-cert",
        ])
        .arg(scratch.0.join("cert.pem"))
        .arg("--tls-key")
        .arg(scratch.0.join("key.pem"))
        .stderr(Stdio::piped());
    let mut daemon = Daemon::start_command(command);
    let stderr = daemon.0.stderr.take().unwrap();
    let (output, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if output.send(line).is_err() {
                break;
            }
        }
    });
    let report = quic_report(&daemon, &lines);
    assert!(report.contains("listener_doq_udp_sockets=1"), "{report}");
    assert!(report.contains("listener_doh3_udp_sockets=1"), "{report}");
    assert!(
        report.contains("managed_doq_udp_sockets=unavailable"),
        "{report}"
    );
    let mut ports = owned_udp_ports(daemon.0.id());
    assert!(ports.len() >= 3, "{ports:?}");
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), 3, "{ports:?}");
    daemon.stop();
    for port in ports {
        std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.reference");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join(format!(
            "pool-config-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn config(&self, peer: &Peer, protocol: Protocol, settings: Value) -> PathBuf {
        std::fs::write(self.0.join("ca.pem"), &peer.pem).unwrap();
        let endpoint = match protocol {
            Protocol::Doq => format!(
                "quic://localhost:{} ({})",
                peer.address.port(),
                peer.address
            ),
            Protocol::Dot => format!("tls://localhost:{} ({})", peer.address.port(), peer.address),
            _ => format!(
                "https://localhost:{}/dns-query ({})",
                peer.address.port(),
                peer.address
            ),
        };
        let input = json!({"networkGroupMap":{"127.0.0.2":"one","127.0.0.3":"two"},
            "forwarders":[{"name":"secure","forwarderProtocol":match protocol { Protocol::Dot=>"tls",Protocol::Doq=>"quic",_=>"https" },
                "forwarderAddresses":[endpoint],"dnssecValidation":false,"connectionPool":settings}],
            "groups":[{"name":"one","forwardings":[{"domains":["lab.example.com"],"forwarders":["secure"]}]},
                       {"name":"two","forwardings":[{"domains":["lab.example.com"],"forwarders":["secure"]}]}]});
        let path = self.0.join("forwarding.json");
        std::fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
        path
    }
    fn native_config(&self, peer: &Peer, protocol: Protocol, settings: Value) -> PathBuf {
        std::fs::write(self.0.join("ca.pem"), &peer.pem).unwrap();
        let target = json!({"mode":if matches!(protocol,Protocol::Dot) { "tls" } else { "https" },
            "address":peer.address.to_string(), "tls_name":"localhost", "validate":false, "connection_pool":settings});
        let input = json!({"views":[{"clients":"127.0.0.2/32","default":target}, {"clients":"127.0.0.3/32","default":target}]});
        let path = self.0.join("resolver.json");
        std::fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
        path
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Daemon(Child, SocketAddr);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Daemon {
    fn command(scratch: &Scratch, reuse: bool) -> Command {
        let mut command = Command::new(DAEMON);
        command.args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
        ]);
        let native = scratch.0.join("resolver.json");
        if native.exists() {
            command
                .arg("--resolver-config")
                .arg(native)
                .env("SSL_CERT_FILE", scratch.0.join("ca.pem"));
        } else {
            command
                .arg("--forwarding-config")
                .arg(scratch.0.join("forwarding.json"))
                .arg("--forwarding-ca")
                .arg(scratch.0.join("ca.pem"));
            if reuse {
                command.args(["--forwarder-doh-reuse", "--forwarder-doq-reuse"]);
            }
        }
        command
    }
    fn start(scratch: &Scratch, reuse: bool) -> Self {
        Self::start_command(Self::command(scratch, reuse))
    }
    fn start_reporting(
        scratch: &Scratch,
        reuse: bool,
    ) -> (Self, std::sync::mpsc::Receiver<String>) {
        let mut command = Self::command(scratch, reuse);
        command.arg("--resource-report").stderr(Stdio::piped());
        let mut daemon = Self::start_command(command);
        let stderr = daemon.0.stderr.take().unwrap();
        let (output, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if output.send(line).is_err() {
                    break;
                }
            }
        });
        (daemon, lines)
    }
    fn start_command(mut command: Command) -> Self {
        let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (ready, readiness) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let line = line.unwrap();
                if let Some(address) = line.strip_prefix("DNS listening on ") {
                    let _ = ready.send(address.parse().unwrap());
                    return;
                }
            }
        });
        // Install the process guard before checking readiness, including on failure.
        let mut daemon = Self(child, "127.0.0.1:0".parse().unwrap());
        daemon.1 = readiness
            .recv_timeout(WINDOW)
            .expect("daemon did not publish readiness");
        daemon
    }
    fn stop(mut self) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let end = Instant::now() + WINDOW;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < end, "daemon exceeded shutdown budget");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

async fn query(client: &UdpSocket, daemon: &Daemon, peer: &mut Peer, id: u16) -> Message {
    let name = format!("n{id}.pool.lab.example.com");
    let mut bytes = Vec::from(id.to_be_bytes());
    bytes.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    client.send_to(&bytes, daemon.1).await.unwrap();
    let mut reply = [0; 512];
    let (length, source) = timeout(WINDOW, client.recv_from(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source, daemon.1);
    let answer = Message::from_vec(&reply[..length]).unwrap();
    assert_eq!(answer.metadata.id, id);
    assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answer.queries, Message::from_vec(&bytes).unwrap().queries);
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.answers[0].data, RData::A(A([192, 0, 2, 45].into())));
    let observed = timeout(WINDOW, peer.requests.recv())
        .await
        .unwrap()
        .unwrap();
    let observed = Message::from_vec(&observed).unwrap();
    assert_eq!(observed.queries[0].name().to_ascii(), name + ".");
    answer
}

#[tokio::test]
async fn s01_resource_001_native_default_pools_report_streams_through_reuse_and_shutdown() {
    for protocol in [Protocol::Dot, Protocol::H2] {
        let mut peer = Peer::start(protocol, 1, true).await;
        let scratch = Scratch::new();
        scratch.native_config(&peer, protocol, Value::Null);
        let (daemon, lines) = Daemon::start_reporting(&scratch, false);
        let read_report = || loop {
            let line = lines.recv_timeout(WINDOW).unwrap();
            if line.starts_with("native_socket_ownership version=1 ") {
                assert!(line.contains("scope=native_non_pool_udp_tcp"), "{line}");
                assert!(line.contains("udp_sockets=0 tcp_streams="), "{line}");
                assert!(line.contains("tcp_connecting=0"), "{line}");
                assert!(line.contains("other_transports=unavailable"), "{line}");
                break line;
            }
        };
        let report = || {
            assert!(
                Command::new("kill")
                    .args(["-USR1", &daemon.0.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            read_report()
        };
        assert!(report().contains("tcp_streams=0 tcp_connecting=0 quiescent=true"));
        let client = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        query(&client, &daemon, &mut peer, 1).await;
        peer.event(Event::Accepted(1)).await;
        for id in 2..=3 {
            let sample = report();
            assert!(
                sample.contains("tcp_streams=1 tcp_connecting=0 quiescent=false"),
                "{sample}"
            );
            query(&client, &daemon, &mut peer, id).await;
            assert!(peer.events.try_recv().is_err());
        }
        daemon.stop();
        let shutdown = read_report();
        assert!(
            shutdown.contains("tcp_streams=0 tcp_connecting=0 quiescent=true"),
            "{shutdown}"
        );
        peer.event(Event::Closed(1)).await;
        assert!(peer.requests.try_recv().is_err());
        peer.finish().await;
    }
}

#[tokio::test]
async fn s01_resource_001_daemon_reports_idle_managed_sockets_and_shutdown_ownership() {
    for (native, protocol) in [
        (false, Protocol::Dot),
        (false, Protocol::H2),
        (false, Protocol::Doq),
        (true, Protocol::Dot),
        (true, Protocol::H2),
    ] {
        let mut peer = Peer::start(protocol, 1, true).await;
        let scratch = Scratch::new();
        let settings =
            json!({"maxConnections":1,"maxIdle":1,"idleTimeoutMs":10000,"maxAgeMs":60000});
        if native {
            scratch.native_config(&peer, protocol, settings);
        } else {
            scratch.config(&peer, protocol, settings);
        }
        let (daemon, lines) = Daemon::start_reporting(&scratch, !matches!(protocol, Protocol::Dot));
        let frame = if native {
            "native_resource_budget version=7 "
        } else {
            "forwarder_resource_budget version=3 "
        };
        let read_report = || loop {
            let line = lines.recv_timeout(WINDOW).unwrap();
            if line.starts_with(frame) {
                assert!(line.contains("socket_scope=project_managed"));
                assert!(line.contains("other_upstream_connections=unavailable"));
                break line;
            }
        };
        let report = || {
            assert!(
                Command::new("kill")
                    .args(["-USR1", &daemon.0.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            read_report()
        };
        let initial = report();
        assert!(initial.contains("quiescent=true"), "{initial}");
        let client = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        query(&client, &daemon, &mut peer, 1).await;
        peer.event(Event::Accepted(1)).await;
        for id in 2..=3 {
            let snapshot = report();
            assert!(snapshot.contains("quiescent=false"), "{snapshot}");
            assert!(
                snapshot.contains("managed_connection_limit=256"),
                "{snapshot}"
            );
            assert!(
                snapshot.contains("managed_connections_reserved=1"),
                "{snapshot}"
            );
            assert!(
                snapshot.contains("managed_connections_claimed=1"),
                "{snapshot}"
            );
            assert!(
                snapshot.contains("managed_upstreams_registered=1"),
                "{snapshot}"
            );
            assert!(
                snapshot.contains("managed_upstream_connection_limit=1"),
                "{snapshot}"
            );
            assert!(
                snapshot.contains("managed_upstream_connections_reserved=1"),
                "{snapshot}"
            );
            assert!(
                snapshot.contains("managed_upstream_connections_claimed=1"),
                "{snapshot}"
            );
            assert!(peer.events.try_recv().is_err());
            query(&client, &daemon, &mut peer, id).await;
        }
        daemon.stop();
        let shutdown = read_report();
        if matches!(protocol, Protocol::Doq) && shutdown.contains("quiescent=false") {
            assert!(
                shutdown.contains("managed_connections_reserved=1"),
                "{shutdown}"
            );
            assert!(
                shutdown.contains("managed_quic_retiring_reservations=1"),
                "{shutdown}"
            );
        } else {
            assert!(shutdown.contains("quiescent=true"), "{shutdown}");
            assert!(
                shutdown.contains("managed_connections_reserved=0"),
                "{shutdown}"
            );
            assert!(
                shutdown.contains("managed_connections_claimed=0"),
                "{shutdown}"
            );
            assert!(
                shutdown.contains("managed_connection_waiters=0"),
                "{shutdown}"
            );
            assert!(
                shutdown.contains("managed_quic_retiring_reservations=0"),
                "{shutdown}"
            );
        }
        peer.event(Event::Closed(1)).await;
        assert!(peer.requests.try_recv().is_err());
        peer.finish().await;
    }
}

#[tokio::test]
async fn s03_pool_lifecycle_001_daemon_applies_capacity_and_view_isolation() {
    for (protocol, reuse, kept) in [
        (Protocol::Dot, false, true),
        (Protocol::H2, true, true),
        (Protocol::H2, false, false),
        (Protocol::Http1, true, false),
        (Protocol::Doq, true, true),
        (Protocol::Doq, false, false),
    ] {
        let mut peer = Peer::start(protocol, 1, true).await;
        let scratch = Scratch::new();
        scratch.config(
            &peer,
            protocol,
            json!({"maxConnections":1,"maxIdle":1,"idleTimeoutMs":10000,"maxAgeMs":60000}),
        );
        let daemon = Daemon::start(&scratch, reuse);
        let one = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let two = UdpSocket::bind("127.0.0.3:0").await.unwrap();
        query(&one, &daemon, &mut peer, 1).await;
        peer.event(Event::Accepted(1)).await;
        if !kept {
            peer.event(Event::Closed(1)).await;
        }
        query(&one, &daemon, &mut peer, 2).await;
        if !kept {
            peer.event(Event::Accepted(2)).await;
            peer.event(Event::Closed(2)).await;
        }
        assert!(peer.events.try_recv().is_err());
        query(&two, &daemon, &mut peer, 3).await;
        if kept {
            peer.event(Event::Closed(1)).await;
            peer.event(Event::Accepted(2)).await;
        } else {
            peer.event(Event::Accepted(3)).await;
            peer.event(Event::Closed(3)).await;
        }
        query(&one, &daemon, &mut peer, 4).await;
        if kept {
            peer.event(Event::Closed(2)).await;
            peer.event(Event::Accepted(3)).await;
        } else {
            peer.event(Event::Accepted(4)).await;
            peer.event(Event::Closed(4)).await;
        }
        daemon.stop();
        if kept {
            peer.event(Event::Closed(3)).await;
        }
        assert!(peer.requests.try_recv().is_err());
        peer.finish().await;
    }
}

#[tokio::test]
async fn s03_pool_lifecycle_001_daemon_applies_zero_idle_idle_expiry_and_maximum_age() {
    for protocol in [Protocol::Dot, Protocol::H2, Protocol::Doq] {
        for settings in [
            json!({"maxConnections":1,"maxIdle":0,"idleTimeoutMs":10000,"maxAgeMs":60000}),
            json!({"maxConnections":1,"maxIdle":1,"idleTimeoutMs":30,"maxAgeMs":60000}),
            json!({"maxConnections":1,"maxIdle":1,"idleTimeoutMs":10000,"maxAgeMs":30}),
        ] {
            let mut peer = Peer::start(protocol, 1, true).await;
            let scratch = Scratch::new();
            scratch.config(&peer, protocol, settings);
            let daemon = Daemon::start(&scratch, matches!(protocol, Protocol::H2 | Protocol::Doq));
            let client = UdpSocket::bind("127.0.0.2:0").await.unwrap();
            for id in 1..=2 {
                query(&client, &daemon, &mut peer, id).await;
                peer.event(Event::Accepted(id as usize)).await;
                // No subsequent query triggers closure: configured timers/retention do.
                peer.event(Event::Closed(id as usize)).await;
            }
            daemon.stop();
            peer.finish().await;
        }
    }
}

#[tokio::test]
async fn s03_pool_lifecycle_001_conflicting_endpoint_aliases_fail_before_readiness() {
    for (protocol, mapped, native) in [
        (Protocol::Dot, false, false),
        (Protocol::Dot, true, false),
        (Protocol::Doq, false, false),
        (Protocol::Doq, true, false),
        (Protocol::Dot, false, true),
        (Protocol::Dot, true, true),
    ] {
        let mut peer = Peer::start(protocol, 1, false).await;
        let scratch = Scratch::new();
        let path = if native {
            scratch.native_config(&peer, protocol, json!({"maxConnections":1}))
        } else {
            scratch.config(&peer, protocol, json!({"maxConnections":1}))
        };
        let mut input: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        if native {
            input["views"][1]["default"]["connection_pool"]["maxConnections"] = json!(2);
            if mapped {
                input["views"][1]["default"]["address"] =
                    json!(format!("[::ffff:127.0.0.1]:{}", peer.address.port()));
            }
        } else {
            let mut alias = input["forwarders"][0].clone();
            alias["name"] = json!("alias");
            alias["connectionPool"] = json!({"maxConnections":2});
            if mapped {
                alias["forwarderAddresses"] = json!([format!(
                    "{}://localhost:{} ([::ffff:127.0.0.1]:{})",
                    if matches!(protocol, Protocol::Doq) {
                        "quic"
                    } else {
                        "tls"
                    },
                    peer.address.port(),
                    peer.address.port()
                )]);
            }
            input["forwarders"].as_array_mut().unwrap().push(alias);
            input["groups"][0]["forwardings"][0]["forwarders"] = json!(["secure", "alias"]);
        }
        std::fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
        let process = Daemon::command(&scratch, false)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut daemon = Daemon(process, "127.0.0.1:0".parse().unwrap());
        let end = Instant::now() + WINDOW;
        let status = loop {
            if let Some(status) = daemon.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < end,
                "invalid pool configuration did not terminate"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(!status.success());
        let mut stderr = String::new();
        let mut stdout = String::new();
        daemon
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        daemon
            .0
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        assert!(stderr.contains(if native {
            "conflicting native connection_pool policies"
        } else {
            "conflicting connectionPool settings"
        }));
        assert!(!stdout.contains("DNS listening"));
        // A successful control pumps the socket observer after the child has
        // exited. Any earlier connection would precede these two events.
        if matches!(protocol, Protocol::Doq) {
            let trust = tdns_transport::DoqTrust::from_pem(&peer.pem).unwrap();
            assert_eq!(
                tdns_transport::exchange_doq(
                    &trust,
                    tdns_transport::OutboundSources::default(),
                    peer.address,
                    "localhost",
                    &[0; 12],
                    tokio::time::Instant::now() + WINDOW
                )
                .await
                .unwrap(),
                [0; 12]
            );
        } else {
            let trust = tdns_transport::TlsTrust::from_pem(&peer.pem).unwrap();
            let control = trust
                .connect(
                    tdns_transport::OutboundSources::default(),
                    peer.address,
                    "localhost",
                    tokio::time::Instant::now() + WINDOW,
                )
                .await
                .unwrap();
            drop(control);
        }
        peer.event(Event::Accepted(1)).await;
        peer.event(Event::Closed(1)).await;
        assert!(peer.events.try_recv().is_err());
        peer.finish().await;
    }
}

#[tokio::test]
async fn s03_pool_lifecycle_001_native_shared_limits_keep_both_views_private() {
    for protocol in [Protocol::Dot, Protocol::H2, Protocol::Http1] {
        let mut peer = Peer::start(protocol, 1, true).await;
        let scratch = Scratch::new();
        scratch.native_config(
            &peer,
            protocol,
            json!({"maxConnections":1,"maxIdle":1,"idleTimeoutMs":10000,"maxAgeMs":60000}),
        );
        let daemon = Daemon::start(&scratch, false);
        let one = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let two = UdpSocket::bind("127.0.0.3:0").await.unwrap();
        let kept = !matches!(protocol, Protocol::Http1);
        query(&one, &daemon, &mut peer, 1).await;
        peer.event(Event::Accepted(1)).await;
        if !kept {
            peer.event(Event::Closed(1)).await;
        }
        query(&one, &daemon, &mut peer, 2).await;
        if !kept {
            peer.event(Event::Accepted(2)).await;
            peer.event(Event::Closed(2)).await;
        }
        assert!(peer.events.try_recv().is_err());
        query(&two, &daemon, &mut peer, 3).await;
        if kept {
            peer.event(Event::Closed(1)).await;
            peer.event(Event::Accepted(2)).await;
        } else {
            peer.event(Event::Accepted(3)).await;
            peer.event(Event::Closed(3)).await;
        }
        query(&one, &daemon, &mut peer, 4).await;
        if kept {
            peer.event(Event::Closed(2)).await;
            peer.event(Event::Accepted(3)).await;
        } else {
            peer.event(Event::Accepted(4)).await;
            peer.event(Event::Closed(4)).await;
        }
        daemon.stop();
        if kept {
            peer.event(Event::Closed(3)).await;
        }
        peer.finish().await;
    }
}

#[tokio::test]
async fn s03_pool_lifecycle_001_native_zero_idle_and_independent_expiry_reach_the_peer() {
    for protocol in [Protocol::Dot, Protocol::H2] {
        for settings in [
            json!({"maxConnections":1,"maxIdle":0}),
            json!({"maxConnections":1,"idleTimeoutMs":30}),
            json!({"maxConnections":1,"maxAgeMs":30}),
        ] {
            let mut peer = Peer::start(protocol, 1, true).await;
            let scratch = Scratch::new();
            scratch.native_config(&peer, protocol, settings);
            let daemon = Daemon::start(&scratch, false);
            let client = UdpSocket::bind("127.0.0.2:0").await.unwrap();
            for id in 1..=2 {
                query(&client, &daemon, &mut peer, id).await;
                peer.event(Event::Accepted(id as usize)).await;
                peer.event(Event::Closed(id as usize)).await;
            }
            daemon.stop();
            peer.finish().await;
        }
    }
}

#[tokio::test]
async fn s03_pool_lifecycle_002_native_http_age_reaches_the_dns_response() {
    for protocol in [Protocol::H2, Protocol::Http1] {
        for (age, ttl) in [(0, 30), (10, 20), (60, 0)] {
            let mut peer = Peer::start_with_age(protocol, 1, true, Some(age)).await;
            let scratch = Scratch::new();
            scratch.native_config(&peer, protocol, json!({"maxConnections":1,"maxIdle":1}));
            let daemon = Daemon::start(&scratch, false);
            let client = UdpSocket::bind("127.0.0.2:0").await.unwrap();
            let response = query(&client, &daemon, &mut peer, 1).await;
            assert_eq!(response.answers[0].ttl, ttl, "HTTP Age {age}");
            peer.event(Event::Accepted(1)).await;
            daemon.stop();
            peer.event(Event::Closed(1)).await;
            assert!(peer.requests.try_recv().is_err());
            peer.finish().await;
        }
    }
}
