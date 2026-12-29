//! S03-CLIENT-FAIRNESS-001: native warm hits bypass a saturated client waiter quota.
#[path = "../../tdns-transport/tests/support/client_io.rs"]
mod client_io;
use base64::Engine as _;
use client_io::H2Client;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::Duration,
};
use tdns_transport::TlsTrust;
use tokio::{
    net::UdpSocket,
    sync::{oneshot, watch},
    time::{Instant, timeout},
};
const WINDOW: Duration = Duration::from_secs(5);

struct Scratch(PathBuf);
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
fn signal(daemon: &Daemon, name: &str) {
    assert!(
        Command::new("kill")
            .args([name, &daemon.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
}
fn snapshot(daemon: &Daemon, lines: &Receiver<String>) -> BTreeMap<(String, String), u64> {
    signal(daemon, "-USR2");
    let next = || lines.recv_timeout(WINDOW).unwrap();
    // DNSCrypt announces its certificate schedule on stderr before readiness.
    // Keep that finite prelude separate from the requested snapshot frame.
    let header = (0..=8)
        .find_map(|_| {
            let line = next();
            (!line.starts_with("DNSCrypt ")).then_some(line)
        })
        .expect("admission snapshot missing after DNSCrypt startup");
    let fields: Vec<_> = header.split_whitespace().collect();
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[..2], ["client_admission", "version=1"]);
    let mut result = BTreeMap::new();
    result.insert(
        ("clients".into(), "active".into()),
        fields[2]
            .strip_prefix("registered_clients=")
            .unwrap()
            .parse()
            .unwrap(),
    );
    for expected in ["connection", "stream", "resolver_waiter"] {
        let line = next();
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[0], format!("resource={expected}"));
        for (field, key) in
            fields[1..]
                .iter()
                .zip(["active", "admitted", "rejected_global", "rejected_client"])
        {
            let value = field
                .strip_prefix(&format!("{key}="))
                .unwrap()
                .parse()
                .unwrap();
            assert!(
                result
                    .insert((expected.into(), key.into()), value)
                    .is_none()
            );
        }
    }
    assert_eq!(result.len(), 13);
    result
}
fn count(snapshot: &BTreeMap<(String, String), u64>, resource: &str, field: &str) -> u64 {
    snapshot[&(resource.into(), field.into())]
}
fn query(name: &str, id: u16) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    message.to_vec().unwrap()
}
fn reply(query: &Message) -> Vec<u8> {
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.queries.clone_from(&query.queries);
    response.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        RData::A(A([192, 0, 2, 77].into())),
    ));
    response.to_vec().unwrap()
}
fn check(wire: &[u8], name: &str, id: u16) {
    let response = Message::from_vec(wire).unwrap();
    assert_eq!(response.metadata.id, id);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.queries[0].name().to_ascii(), name);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        response.answers[0].data,
        RData::A(A([192, 0, 2, 77].into()))
    );
}

#[derive(Clone, Copy)]
enum ClientProtocol {
    Http2,
    #[cfg(feature = "dnscrypt")]
    DnsCrypt,
}

#[tokio::test]
async fn s03_client_fairness_001_shared_nat_waiter_capacity_recovers_after_release() {
    trial(ClientProtocol::Http2).await;
    #[cfg(feature = "dnscrypt")]
    trial(ClientProtocol::DnsCrypt).await;
}

async fn trial(protocol: ClientProtocol) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = peer.local_addr().unwrap();
    let (observed, mut observations) = tokio::sync::mpsc::unbounded_channel();
    let (release, mut released) = oneshot::channel();
    let (stop, mut stopped) = watch::channel(false);
    let serving = tokio::spawn(async move {
        let mut bytes = [0; 4096];
        let mut held: Option<(Message, SocketAddr)> = None;
        loop {
            tokio::select! {
                _=stopped.changed()=>break,
                _=&mut released,if held.is_some()=>{let (query,from)=held.take().unwrap();peer.send_to(&reply(&query),from).await.unwrap();},
                incoming=peer.recv_from(&mut bytes)=>{
                    let (size,from)=incoming.unwrap();let query=Message::from_vec(&bytes[..size]).unwrap();let name=query.queries[0].name().to_ascii();
                    if name=="held.pool.lab.example.com." { assert!(held.is_none());held=Some((query,from)); }
                    else { peer.send_to(&reply(&query),from).await.unwrap(); }
                    observed.send(name).unwrap();
                }
            }
        }
    });
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.reference");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join(format!("client-fairness-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(certificate.cert.der())
    );
    std::fs::write(scratch.0.join("cert.pem"), &pem).unwrap();
    std::fs::write(
        scratch.0.join("key.pem"),
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD
                .encode(certificate.signing_key.serialize_der())
        ),
    )
    .unwrap();
    std::fs::write(scratch.0.join("resolver.json"),json!({"views":[{"clients":"127.0.0.0/8","default":{"mode":"udp","address":upstream,"validate":false}}],"limits":{"workers":4,"queue":8,"waiters":16,"entries":64,"client_ms":2900,"worker_ms":4000}}).to_string()).unwrap();
    #[cfg(feature = "dnscrypt")]
    let crypt = match protocol {
        ClientProtocol::Http2 => None,
        ClientProtocol::DnsCrypt => {
            let (tcp, udp) = tdns_transport::bind_dns("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            // Public fixture key for the existing synthetic signing seed [13;32].
            let provider = [
                145, 162, 138, 11, 116, 56, 21, 147, 164, 217, 70, 149, 121, 32, 137, 38, 175, 200,
                173, 130, 200, 131, 155, 118, 68, 53, 155, 158, 186, 154, 75, 58,
            ];
            let stamp = tdns_dnscrypt::Stamp::new(
                tcp.local_addr().unwrap(),
                provider,
                "2.fairness.lab.example.com",
            )
            .unwrap();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as u32;
            let bundle = tdns_dnscrypt::issue(&[13; 32], 1, now - 10, now + 600).unwrap();
            std::fs::write(scratch.0.join("bundle.bin"), &*bundle).unwrap();
            Some((stamp, tcp, udp))
        }
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_tdnsd"));
    command
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dot-listen",
            "127.0.0.1:0",
            "--doh2-listen",
            "127.0.0.1:0",
            "--encrypted-connections-per-client",
            "3",
            "--encrypted-streams-per-client",
            "3",
            "--encrypted-resolver-waiters-per-client",
            "1",
            "--dns-request-timeout-ms",
            "6000",
        ])
        .arg("--tls-cert")
        .arg(scratch.0.join("cert.pem"))
        .arg("--tls-key")
        .arg(scratch.0.join("key.pem"))
        .arg("--resolver-config")
        .arg(scratch.0.join("resolver.json"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(feature = "dnscrypt")]
    let stamp = crypt.as_ref().map(|(stamp, _, _)| {
        command
            .arg("--dnscrypt-listen")
            .arg(stamp.address().to_string())
            .arg("--dnscrypt-stamp")
            .arg(stamp.encode())
            .arg("--dnscrypt-bundle")
            .arg(scratch.0.join("bundle.bin"));
        stamp.clone()
    });
    #[cfg(feature = "dnscrypt")]
    drop(crypt);
    let mut daemon = Daemon(command.spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (ready, readiness) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if ready.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let stderr = daemon.0.stderr.take().unwrap();
    let (logged, logs) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            if logged.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let mut dot_addr = None;
    let mut h2_addr = None;
    while dot_addr.is_none() || h2_addr.is_none() {
        let line = readiness.recv_timeout(WINDOW).unwrap();
        if let Some(value) = line.strip_prefix("DoT listening on ") {
            dot_addr = Some(value.parse().unwrap())
        }
        if let Some(value) = line.strip_prefix("DoH2 listening on ") {
            h2_addr = Some(value.parse().unwrap())
        }
    }
    assert!(snapshot(&daemon, &logs).values().all(|count| *count == 0));
    let dot_trust = TlsTrust::from_pem(pem.as_bytes()).unwrap();
    let h2_trust = TlsTrust::from_doh_pem(pem.as_bytes()).unwrap();
    let mut first = client_io::dot(&dot_trust, dot_addr.unwrap(), [127, 0, 0, 1].into()).await;
    let warm = "warm.pool.lab.example.com.";
    let held = "held.pool.lab.example.com.";
    let denied = "denied.pool.lab.example.com.";
    let other = "other.pool.lab.example.com.";
    client_io::send(&mut first, &query(warm, 1)).await;
    check(&client_io::receive(&mut first).await, warm, 1);
    assert_eq!(
        timeout(WINDOW, observations.recv()).await.unwrap().unwrap(),
        warm
    );
    client_io::send(&mut first, &query(held, 2)).await;
    assert_eq!(
        timeout(WINDOW, observations.recv()).await.unwrap().unwrap(),
        held
    );
    let h2 = H2Client::connect(&h2_trust, h2_addr.unwrap(), [127, 0, 0, 1].into()).await;
    let (status, response) = H2Client::response(h2.begin(&query(warm, 0)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    check(&response, warm, 0);
    match protocol {
        ClientProtocol::Http2 => {
            let (status, response) = H2Client::response(h2.begin(&query(denied, 0)).await).await;
            assert_eq!(status, http::StatusCode::SERVICE_UNAVAILABLE);
            assert!(response.is_empty());
        }
        #[cfg(feature = "dnscrypt")]
        ClientProtocol::DnsCrypt => {
            let client = tdns_dnscrypt::Client::new(
                stamp.clone().unwrap(),
                Some([127, 0, 0, 1].into()),
                Duration::from_millis(200),
            )
            .unwrap();
            assert!(
                client
                    .query(&Message::from_vec(&query(denied, 4)).unwrap())
                    .await
                    .is_err()
            );
        }
    }
    let during = snapshot(&daemon, &logs);
    assert_eq!(count(&during, "resolver_waiter", "active"), 1);
    assert_eq!(count(&during, "resolver_waiter", "admitted"), 2);
    let rejected = count(&during, "resolver_waiter", "rejected_client");
    match protocol {
        ClientProtocol::Http2 => assert_eq!(rejected, 1),
        #[cfg(feature = "dnscrypt")]
        ClientProtocol::DnsCrypt => assert!(rejected >= 1),
    }
    let second = match protocol {
        ClientProtocol::Http2 => {
            let mut second =
                client_io::dot(&dot_trust, dot_addr.unwrap(), [127, 0, 0, 2].into()).await;
            client_io::send(&mut second, &query(other, 3)).await;
            check(&client_io::receive(&mut second).await, other, 3);
            Some(second)
        }
        #[cfg(feature = "dnscrypt")]
        ClientProtocol::DnsCrypt => {
            let client = tdns_dnscrypt::Client::new(
                stamp.clone().unwrap(),
                Some([127, 0, 0, 2].into()),
                Duration::from_secs(1),
            )
            .unwrap();
            let response = client
                .query(&Message::from_vec(&query(other, 3)).unwrap())
                .await
                .unwrap();
            check(&response, other, 3);
            None
        }
    };
    // This successful control pumps the same peer observer after the denied
    // lookup. A leaked denied query would appear before the other client.
    assert_eq!(
        timeout(WINDOW, observations.recv()).await.unwrap().unwrap(),
        other
    );
    release.send(()).unwrap();
    check(&client_io::receive(&mut first).await, held, 2);
    assert!(
        timeout(Duration::from_millis(100), observations.recv())
            .await
            .is_err()
    );
    let after = snapshot(&daemon, &logs);
    assert_eq!(count(&after, "resolver_waiter", "active"), 0);
    assert_eq!(count(&after, "resolver_waiter", "admitted"), 3);
    assert_eq!(
        count(&after, "resolver_waiter", "rejected_client"),
        rejected
    );

    // Both encrypted connections use the same kernel peer address, as clients
    // behind one NAT do. After the held waiter releases, the rejected cold
    // request must reach the peer and complete on the same address.
    match protocol {
        ClientProtocol::Http2 => {
            let (status, response) = H2Client::response(h2.begin(&query(denied, 5)).await).await;
            assert_eq!(status, http::StatusCode::OK);
            check(&response, denied, 5);
        }
        #[cfg(feature = "dnscrypt")]
        ClientProtocol::DnsCrypt => {
            let client = tdns_dnscrypt::Client::new(
                stamp.clone().unwrap(),
                Some([127, 0, 0, 1].into()),
                Duration::from_secs(1),
            )
            .unwrap();
            let response = client
                .query(&Message::from_vec(&query(denied, 5)).unwrap())
                .await
                .unwrap();
            check(&response, denied, 5);
        }
    }
    assert_eq!(
        timeout(WINDOW, observations.recv()).await.unwrap().unwrap(),
        denied
    );
    assert!(
        timeout(Duration::from_millis(100), observations.recv())
            .await
            .is_err()
    );
    let recovered = snapshot(&daemon, &logs);
    assert_eq!(count(&recovered, "resolver_waiter", "active"), 0);
    assert_eq!(count(&recovered, "resolver_waiter", "admitted"), 4);
    assert_eq!(
        count(&recovered, "resolver_waiter", "rejected_client"),
        rejected
    );
    drop((first, second, h2));
    timeout(WINDOW, async {
        loop {
            let snapshot = snapshot(&daemon, &logs);
            if count(&snapshot, "clients", "active") == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await
        }
    })
    .await
    .unwrap();
    signal(&daemon, "-TERM");
    let end = Instant::now() + WINDOW;
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < end);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stop.send_replace(true);
    serving.await.unwrap();
}
