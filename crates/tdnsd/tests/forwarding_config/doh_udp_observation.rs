//! S05-FORWARD-003: actual interrupted receives must not falsify UDP observations.
#![cfg(target_os = "linux")]

use super::doh_peer::{WAIT, recv_for, udp};
use super::*;
use std::os::fd::AsRawFd;
use std::process::ChildStdin;
use std::sync::atomic::AtomicBool;

struct Signaller {
    child: Child,
    input: ChildStdin,
    output: mpsc::Receiver<String>,
}

impl Signaller {
    fn start(tid: &str) -> Self {
        let mut child = Command::new("python3")
            .args(["-u", "-c", include_str!("doh_signal.py")])
            .args([std::process::id().to_string(), tid.to_owned()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (ready, output) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if ready.send(line).is_err() {
                    break;
                }
            }
        });
        let mut process = Self {
            child,
            input,
            output,
        };
        process.expect("ready");
        process
    }

    fn expect(&mut self, expected: &str) {
        let line = self.output.recv_timeout(WAIT).unwrap();
        assert_eq!(line.trim(), expected);
    }

    fn signal(&mut self) {
        self.input.write_all(b"signal\n").unwrap();
        self.expect("sent");
    }

    fn finish(&mut self) {
        self.input.write_all(b"stop\n").unwrap();
        let until = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < until, "signal controller did not exit");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for Signaller {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for_receive(tid: &str, fd: i32, done: &AtomicBool) -> bool {
    let until = Instant::now() + WAIT;
    let expected_fd = format!("0x{fd:x}");
    while !done.load(Ordering::SeqCst) {
        let syscall = std::fs::read_to_string(format!("/proc/self/task/{tid}/syscall")).unwrap();
        // The socket is used only for recvfrom while this controller runs.
        // Observing its first syscall argument avoids a timing-only signal probe.
        if syscall.split_ascii_whitespace().nth(1) == Some(expected_fd.as_str()) {
            return true;
        }
        assert!(
            Instant::now() < until,
            "fixture did not block on its UDP socket"
        );
        thread::sleep(Duration::from_millis(1));
    }
    false
}

fn trial(early_reply: bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let mut signals =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2()).unwrap();
    let tid = std::fs::read_link("/proc/thread-self")
        .unwrap()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let client = udp();
    let address = client.local_addr().unwrap();
    let fd = client.as_raw_fd();
    let sender = udp();
    let source = sender.local_addr().unwrap();
    let mut signaller = Signaller::start(&tid);
    let done = Arc::new(AtomicBool::new(false));
    let finished = done.clone();
    let controller = thread::spawn(move || {
        let mut sent = 0;
        for _ in 0..20 {
            if !wait_for_receive(&tid, fd, &finished) {
                break;
            }
            signaller.signal();
            sent += 1;
            if early_reply && sent == 3 {
                sender.send_to(b"observed-reply", address).unwrap();
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        // A retry that starts a fresh timeout after each signal would accept
        // this late packet. The declared 250 ms observation must already end.
        if !early_reply && !finished.load(Ordering::SeqCst) {
            sender.send_to(b"late-reply", address).unwrap();
        }
        signaller.finish();
        sent
    });
    let mut packet = [0; 64];
    let received = recv_for(&client, &mut packet, Duration::from_millis(250));
    done.store(true, Ordering::SeqCst);
    let sent = controller.join().unwrap();
    assert_eq!(client.read_timeout().unwrap(), Some(WAIT));
    if early_reply {
        let (size, peer) = received.unwrap();
        assert_eq!(peer, source);
        assert_eq!(&packet[..size], b"observed-reply");
        assert_eq!(sent, 3);
    } else {
        assert!(
            matches!(&received, Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
            "negative observation returned {received:?}"
        );
        assert!(sent >= 2, "signal interruption control was not exercised");
    }
    assert_eq!(
        runtime
            .block_on(tokio::time::timeout(WAIT, signals.recv()))
            .unwrap(),
        Some(())
    );
}

#[test]
fn s05_forward_003_udp_observer_keeps_deadline_across_real_signal_interruptions() {
    trial(false);
}

#[test]
fn s05_forward_003_udp_observer_detects_a_reply_after_real_signal_interruptions() {
    trial(true);
}

#[test]
fn s05_forward_003_udp_observer_checks_queued_packet_at_zero_budget() {
    let client = udp();
    let sender = udp();
    sender
        .send_to(b"queued-reply", client.local_addr().unwrap())
        .unwrap();
    let mut packet = [0; 64];
    let (size, source) = recv_for(&client, &mut packet, Duration::ZERO).unwrap();
    assert_eq!(source, sender.local_addr().unwrap());
    assert_eq!(&packet[..size], b"queued-reply");
    assert_eq!(client.read_timeout().unwrap(), Some(WAIT));
    assert!(
        matches!(recv_for(&client, &mut packet, Duration::ZERO), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
}
