use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
}

#[test]
fn refuses_non_loopback_admin() {
    for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
        let output = Command::new(DAEMON)
            .args(["--admin-listen", addr])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("requires a loopback address"));
    }
}

#[test]
fn loopback_readiness_size_limit_and_sigterm() {
    let child = Command::new(DAEMON)
        .args(["--admin-listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);
    let stdout = daemon.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let _ = sender.send(line);
    });
    let line = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    let addr: SocketAddr = line
        .trim_end()
        .strip_prefix("admin listening on ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());

    let mut valid = connect(addr);
    valid
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n")
        .unwrap();
    valid.write_all(b"\r\n").unwrap();
    let mut response = String::new();
    valid.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("\r\n\r\nok\n"));

    let mut oversized = connect(addr);
    oversized.write_all(&[b'a'; 2048]).unwrap();
    response.clear();
    oversized.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 431"));

    let mut unfinished = connect(addr);
    unfinished.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
    stop(&mut daemon);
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

#[test]
fn explicit_dns_listener_answers_on_both_udp_and_tcp() {
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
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
    let line = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    let listener: SocketAddr = line
        .strip_prefix("DNS listening on ")
        .unwrap()
        .parse()
        .unwrap();
    let query = b"\x8b\x2a\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01";

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    udp.send_to(query, listener).unwrap();
    let mut response = [0; 512];
    let (len, peer) = udp.recv_from(&mut response).unwrap();
    assert_eq!(peer, listener);
    assert_eq!(len, query.len());
    assert_eq!(&response[..2], &query[..2]);
    assert_eq!(&response[2..4], &[0x81, 5]); // QR, RD, and REFUSED. Recursion is unavailable.
    assert_eq!(&response[4..len], &query[4..]);

    let mut tcp = connect(listener);
    let prefix = u16::try_from(query.len()).unwrap().to_be_bytes();
    tcp.write_all(&[prefix.as_slice(), query].concat()).unwrap();
    let mut tcp_response = vec![0; len + 2];
    tcp.read_exact(&mut tcp_response).unwrap();
    assert_eq!(&tcp_response[..2], &prefix);
    assert_eq!(&tcp_response[2..], &response[..len]);

    stop(&mut daemon);
}

#[test]
fn encrypted_listeners_require_an_identity_and_concrete_address() {
    for flag in [
        "--dot-listen",
        "--doh2-listen",
        "--doh3-listen",
        "--doq-listen",
    ] {
        let missing = Command::new(DAEMON)
            .args([flag, "127.0.0.1:0"])
            .output()
            .unwrap();
        assert_eq!(missing.status.code(), Some(2));
        assert!(missing.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&missing.stderr)
                .contains("require both --tls-cert and --tls-key")
        );

        let wildcard = Command::new(DAEMON)
            .args([flag, "0.0.0.0:0"])
            .output()
            .unwrap();
        assert_eq!(wildcard.status.code(), Some(2));
        assert!(wildcard.stdout.is_empty());
        assert!(String::from_utf8_lossy(&wildcard.stderr).contains("requires a concrete"));
    }
}

#[test]
fn encrypted_configuration_failure_does_not_publish_readiness() {
    // The test executable is an existing regular file that cannot parse as PEM.
    let binary = std::env::current_exe().unwrap();
    let output = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dot-listen",
            "127.0.0.1:0",
            "--tls-cert",
        ])
        .arg(&binary)
        .arg("--tls-key")
        .arg(&binary)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("TLS certificate"));
}

#[test]
fn explicit_proxy_listeners_dispatch_wire_dns_on_both_transports() {
    let child = Command::new(DAEMON)
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--proxy-udp-listen",
            "127.0.0.1:0",
            "--proxy-tcp-listen",
            "127.0.0.1:0",
            "--proxy-trust",
            "127.0.0.1",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);
    let stdout = daemon.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().skip(1).take(2) {
            sender.send(line.unwrap()).unwrap();
        }
    });
    let addresses: Vec<SocketAddr> = ["PROXY UDP listening on ", "PROXY TCP listening on "]
        .into_iter()
        .map(|prefix| {
            receiver
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .strip_prefix(prefix)
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    let query = b"\x97\x22\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01";

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let local_v2 = b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0";
    udp.send_to(&[local_v2.as_slice(), query].concat(), addresses[0])
        .unwrap();
    let mut answer = [0; 512];
    let (size, from) = udp.recv_from(&mut answer).unwrap();
    assert_eq!(from, addresses[0]);
    assert_eq!(size, query.len());
    assert_eq!(&answer[..2], &query[..2]);
    assert_eq!(&answer[2..4], &[0x81, 5]);
    assert_eq!(&answer[4..size], &query[4..]);

    let mut tcp = connect(addresses[1]);
    let forwarded_v1 = b"PROXY TCP4 192.0.2.20 192.0.2.40 1234 53\r\n";
    let length = u16::try_from(query.len()).unwrap().to_be_bytes();
    tcp.write_all(&[forwarded_v1.as_slice(), length.as_slice(), query].concat())
        .unwrap();
    let mut reply = vec![0; size + 2];
    tcp.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..2], &length);
    assert_eq!(&reply[2..], &answer[..size]);
    stop(&mut daemon);
}

#[test]
fn proxy_configuration_requires_both_a_listener_and_trusted_peer() {
    for flags in [
        ["--proxy-udp-listen", "127.0.0.1:0"],
        ["--proxy-tcp-listen", "127.0.0.1:0"],
        ["--proxy-trust", "127.0.0.1"],
    ] {
        let output = Command::new(DAEMON).args(flags).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("must be configured together"));
    }
}
