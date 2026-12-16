use std::{
    io::{self, Read},
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
    time::Duration,
};

use tdns_policy::forwarding::{AdGuardUpstreams, ForwardGroup, ForwardRoute, ForwardingPolicy};

const READ_LIMIT: usize = 96;
const INITIAL: &[u8] = b"127.0.0.1:55301\n[/lab.example/]127.0.0.1:55302\n";
const REPLACEMENT: &[u8] = b"127.0.0.1:55303\n[/lab.example/]127.0.0.1:55304\n";

struct PausedReader<'a> {
    gate: Option<(SyncSender<()>, Receiver<()>)>,
    data: &'a [u8],
}

impl Read for PausedReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if let Some((ready, resume)) = self.gate.take() {
            ready.send(()).map_err(io::Error::other)?;
            resume
                .recv_timeout(Duration::from_secs(5))
                .map_err(io::Error::other)?;
        }
        self.data.read(output)
    }
}

fn policy(upstreams: &AdGuardUpstreams) -> ForwardingPolicy {
    ForwardingPolicy::new(
        vec![("127.0.0.0/8".parse().unwrap(), 0)],
        vec![ForwardGroup {
            name: "primary".into(),
            enabled: true,
            rules: Vec::new(),
            upstream_files: vec![upstreams.clone()],
        }],
    )
    .unwrap()
}

fn route<'a>(policy: &'a ForwardingPolicy, name: &str) -> Option<ForwardRoute<'a>> {
    let labels: Vec<_> = name.split('.').map(str::as_bytes).collect();
    policy.select(IpAddr::V4(Ipv4Addr::LOCALHOST), &labels, || false)
}

#[test]
fn current_routes_stay_available_during_a_reload_and_existing_routes_keep_their_targets() {
    let source = AdGuardUpstreams::new(true, READ_LIMIT);
    source.reload(INITIAL).unwrap();
    let policy = policy(&source);
    let held = route(&policy, "lab.example").unwrap();
    let (reader_started, waiting) = mpsc::sync_channel(0);
    let (resume, paused) = mpsc::sync_channel(0);
    let work = thread::spawn(move || {
        source.reload(PausedReader {
            gate: Some((reader_started, paused)),
            data: REPLACEMENT,
        })
    });
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    let pending_specific = route(&policy, "lab.example").unwrap();
    let pending_default = route(&policy, "other.example").unwrap();
    resume.send(()).unwrap();
    work.join().unwrap().unwrap();

    assert_eq!(held.targets[0].endpoint, "127.0.0.1:55302");
    assert_eq!(pending_specific.targets[0].endpoint, "127.0.0.1:55302");
    assert_eq!(pending_default.targets[0].endpoint, "127.0.0.1:55301");
    assert_eq!(
        route(&policy, "lab.example").unwrap().targets[0].endpoint,
        "127.0.0.1:55304"
    );
    assert_eq!(
        route(&policy, "other.example").unwrap().targets[0].endpoint,
        "127.0.0.1:55303"
    );
}

#[test]
fn file_limit_and_read_errors_keep_the_previous_routes() {
    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    let source = AdGuardUpstreams::new(true, READ_LIMIT);
    let policy = policy(&source);
    assert!(route(&policy, "lab.example").is_none());
    source.reload(INITIAL).unwrap();
    let active = route(&policy, "lab.example").unwrap();
    source.reload(INITIAL).unwrap();
    assert!(Arc::ptr_eq(
        &active.targets,
        &route(&policy, "lab.example").unwrap().targets
    ));

    let mut over_limit = Vec::from(REPLACEMENT);
    over_limit.push(b'#');
    over_limit.resize(READ_LIMIT + 1, b' ');
    for update in [&over_limit[..], &[0xff][..]] {
        assert_eq!(
            source.reload(update).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            route(&policy, "lab.example").unwrap().targets[0].endpoint,
            "127.0.0.1:55302"
        );
    }
    assert_eq!(
        source.reload(FailingReader).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        route(&policy, "lab.example").unwrap().targets[0].endpoint,
        "127.0.0.1:55302"
    );

    source.reload(b"# no routes\n".as_slice()).unwrap();
    assert!(route(&policy, "lab.example").is_none());
}
