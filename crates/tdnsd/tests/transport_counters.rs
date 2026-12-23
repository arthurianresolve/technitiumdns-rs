//! S03-TRANSPORT-COUNTERS-001: operator snapshots from two independent daemons.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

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
    signal(daemon, "-USR1");
    let next = || lines.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(next(), "transport_counters version=1");
    let mut counts = BTreeMap::new();
    for _ in 0..8 * tdns_transport::TransportEvent::ALL.len() {
        let line = next();
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 3);
        let transport = fields[0].strip_prefix("transport=").unwrap().to_owned();
        let event = fields[1].strip_prefix("event=").unwrap().to_owned();
        let count = fields[2].strip_prefix("count=").unwrap().parse().unwrap();
        assert!(counts.insert((transport, event), count).is_none());
    }
    counts
}

#[test]
fn s03_transport_counters_001_signal_snapshot_and_dns_rejection() {
    for _ in 0..2 {
        let mut daemon = Daemon(
            Command::new(env!("CARGO_BIN_EXE_tdnsd"))
                .args([
                    "--admin-listen",
                    "127.0.0.1:0",
                    "--dns-listen",
                    "127.0.0.1:0",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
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
        let (output, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                if output.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let address: SocketAddr = loop {
            let line = readiness.recv_timeout(Duration::from_secs(3)).unwrap();
            if let Some(address) = line.strip_prefix("DNS listening on ") {
                break address.parse().unwrap();
            }
        };
        assert!(snapshot(&daemon, &lines).values().all(|count| *count == 0));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client.send(&[0]).unwrap();
        let malformed = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        client.send(&malformed).unwrap();
        let mut response = [0; 512];
        let length = client.recv(&mut response).unwrap();
        assert_eq!(length, 12);
        assert_eq!(&response[..2], &[0x12, 0x34]);
        assert_eq!(response[3] & 15, 1); // prescribed FORMERR
        let query = b"\x12\x35\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01";
        client.send(query).unwrap();
        let length = client.recv(&mut response).unwrap();
        assert!(length >= 12);
        assert_eq!(&response[..2], &[0x12, 0x35]);
        assert_eq!(response[3] & 15, 5); // no configured resolver: REFUSED
        let counts = snapshot(&daemon, &lines);
        let udp = |event: &str| counts[&("Udp".to_owned(), event.to_owned())];
        assert_eq!(udp("received"), 3);
        assert_eq!(udp("malformed"), 1);
        assert_eq!(udp("malformed_dns"), 1);
        assert_eq!(udp("dispatched"), 2);
        assert_eq!(udp("replied"), 2);
        assert_eq!(udp("send_failure"), 0);
        assert_eq!(snapshot(&daemon, &lines), counts); // snapshots never reset totals
        signal(&daemon, "-TERM");
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = daemon.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < end, "daemon exceeded shutdown budget");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
