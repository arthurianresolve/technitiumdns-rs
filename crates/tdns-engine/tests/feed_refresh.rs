use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tdns_engine::feeds::{FeedRules, ManagedFeed};
use tdns_policy::refresh::RefreshOutcome;
use tdns_policy::{Action, FeedFormat};
use tdns_transport::feed::{FeedDownloader, FeedFetchError};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const CACHE_PATH: &str = "TDNS_S04_REFRESH_PROBE_DIR";
const PEER_ADDR: &str = "TDNS_S04_REFRESH_PROBE_ADDR";
const OLD: &str = "Mon, 14 Dec 2026 10:00:00 GMT";
const NEW: &str = "Mon, 14 Dec 2026 11:00:00 GMT";
const FORMAT: FeedFormat = FeedFormat::Core(Action::Block);
static SCRATCH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        loop {
            let nonce = SCRATCH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("tdns-refresh-{}-{nonce}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create the feed test directory: {error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn request(listener: &TcpListener, path: &str, validator: Option<&str>) -> TcpStream {
    let (stream, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    timeout(Duration::from_secs(3), reader.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(line, format!("GET {path} HTTP/1.1\r\n"));
    let mut observed = None;
    loop {
        line.clear();
        let bytes = timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(bytes, 0);
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("if-modified-since")
        {
            assert!(observed.replace(value.trim().to_owned()).is_none());
        }
    }
    assert_eq!(observed.as_deref(), validator);
    reader.into_inner()
}

async fn reply(mut stream: TcpStream, status: &str, modified: Option<&str>, body: &str) {
    let header = modified
        .map(|value| format!("Last-Modified: {value}\r\n"))
        .unwrap_or_default();
    let message = format!(
        "HTTP/1.1 {status}\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(message.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
}

fn assert_rules(read: &FeedRules, present: &[&str], absent: &[&str]) {
    let rules = read.current().expect("expected published rules");
    for name in present {
        assert!(rules.find(name, Action::Block).is_some(), "missing {name}");
    }
    for name in absent {
        assert!(
            rules.find(name, Action::Block).is_none(),
            "unexpected {name}"
        );
    }
}

#[tokio::test]
async fn q022_http_refreshes_publish_independently_and_recover_in_a_new_process() {
    timeout(Duration::from_secs(12), async {
        let scratch = Scratch::new();
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = peer.local_addr().unwrap();
        let a = ManagedFeed::open(format!("http://{address}/a").parse().unwrap(), scratch.0.join("a"), FORMAT, 1024).unwrap();
        let b = ManagedFeed::open(format!("http://{address}/b").parse().unwrap(), scratch.0.join("b"), FORMAT, 1024).unwrap();
        let a_reader = a.subscribe();
        let b_reader = b.subscribe();
        assert!(a_reader.current().is_none() && b_reader.current().is_none());
        let downloader = FeedDownloader::new(Duration::from_secs(4)).unwrap();
        let (b_held, holding) = oneshot::channel();
        let peer = tokio::spawn(async move {
            reply(request(&peer, "/a", None).await, "200 OK", Some(OLD), "||a-old.lab.example.com^\n||shared.lab.example.com^\n").await;
            reply(request(&peer, "/b", None).await, "200 OK", Some(OLD), "||b-old.lab.example.com^\n||shared.lab.example.com^\n").await;
            let b_stream = request(&peer, "/b", Some(OLD)).await;
            b_held.send(()).unwrap();
            reply(request(&peer, "/a", Some(OLD)).await, "200 OK", Some(NEW), "||a-new.lab.example.com^\n||shared.lab.example.com^\n").await;
            reply(b_stream, "503 Service Unavailable", None, "").await;
            reply(request(&peer, "/b", Some(OLD)).await, "200 OK", Some(NEW), "<invalid>\n").await;
            reply(request(&peer, "/b", Some(OLD)).await, "304 Not Modified", None, "").await;
        });
        for feed in [&a, &b] {
            let report = feed.refresh(&downloader).await.unwrap();
            assert_eq!(report.outcome, RefreshOutcome::Published);
            assert!(report.fetch_error.is_none());
        }
        let retained_b = b_reader.current().unwrap();
        assert_rules(&a_reader, &["a-old.lab.example.com"], &["a-new.lab.example.com"]);
        let b_failed = async { b.refresh(&downloader).await.unwrap() };
        let a_changed = async {
            holding.await.unwrap();
            assert_rules(&b_reader, &["shared.lab.example.com", "child.b-old.lab.example.com"], &["b-new.lab.example.com"]);
            a.refresh(&downloader).await.unwrap()
        };
        let (failed, changed) = tokio::join!(b_failed, a_changed);
        assert!(matches!(failed.fetch_error, Some(FeedFetchError::Status(status)) if status.as_u16() == 503));
        assert_eq!(failed.outcome, RefreshOutcome::FetchFailed);
        assert_eq!(changed.outcome, RefreshOutcome::Published);
        assert_rules(&a_reader, &["a-new.lab.example.com", "shared.lab.example.com"], &["a-old.lab.example.com"]);
        assert_eq!(b.refresh(&downloader).await.unwrap().outcome, RefreshOutcome::NoUsableRules);
        assert_eq!(b.refresh(&downloader).await.unwrap().outcome, RefreshOutcome::NotModified);
        assert!(Arc::ptr_eq(&retained_b, &b_reader.current().unwrap()));
        peer.await.unwrap();
        drop((a, b, a_reader, b_reader));

        for (replacement, format) in [
            (format!("http://{address}/other?token=synthetic-secret"), FORMAT),
            (format!("http://{address}/a"), FeedFormat::AdvancedAdblock),
        ] {
            let replaced = ManagedFeed::open(replacement.parse().unwrap(), scratch.0.join("a"), format, 1024).unwrap();
            assert!(replaced.subscribe().current().is_none());
        }
        let path = scratch.0.clone();
        let result = tokio::task::spawn_blocking(move || {
            Command::new(std::env::current_exe()?).args(["--ignored", "--exact", "q022_restart_probe"])
                .env(CACHE_PATH, path).env(PEER_ADDR, address.to_string()).output()
        }).await.unwrap().unwrap();
        assert!(result.status.success(), "{}\n{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
        assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
    }).await.unwrap();
}

#[test]
#[ignore = "fresh-process recovery probe launched by the Q022 loopback test"]
fn q022_restart_probe() -> io::Result<()> {
    let directory = PathBuf::from(std::env::var_os(CACHE_PATH).expect("probe directory"));
    let address = std::env::var(PEER_ADDR).expect("probe peer address");
    let source = |feed| format!("http://{address}/{feed}").parse().unwrap();
    let a = ManagedFeed::open(source("a"), directory.join("a"), FORMAT, 1024)?;
    let b = ManagedFeed::open(source("b"), directory.join("b"), FORMAT, 1024)?;
    assert_rules(
        &a.subscribe(),
        &["a-new.lab.example.com", "shared.lab.example.com"],
        &["a-old.lab.example.com"],
    );
    assert_rules(
        &b.subscribe(),
        &["child.b-old.lab.example.com", "shared.lab.example.com"],
        &["b-new.lab.example.com"],
    );
    Ok(())
}

#[tokio::test]
async fn q022_serializes_same_feed_refresh_and_cancellation_releases_the_writer() {
    timeout(Duration::from_secs(8), async {
        let scratch = Scratch::new();
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = format!("http://{}/feed", peer.local_addr().unwrap())
            .parse()
            .unwrap();
        let feed =
            Arc::new(ManagedFeed::open(source, scratch.0.join("list"), FORMAT, 1024).unwrap());
        let read = feed.subscribe();
        let downloader = Arc::new(FeedDownloader::new(Duration::from_secs(3)).unwrap());
        let (stalled, waiting) = oneshot::channel();
        let peer = tokio::spawn(async move {
            reply(
                request(&peer, "/feed", None).await,
                "200 OK",
                Some(OLD),
                "prior.example",
            )
            .await;
            reply(
                request(&peer, "/feed", Some(OLD)).await,
                "200 OK",
                Some(NEW),
                "updated.example",
            )
            .await;
            let stalled_request = request(&peer, "/feed", Some(NEW)).await;
            stalled.send(()).unwrap();
            reply(
                request(&peer, "/feed", Some(NEW)).await,
                "304 Not Modified",
                None,
                "",
            )
            .await;
            drop(stalled_request);
        });
        let (first, second) =
            tokio::join!(biased; feed.refresh(&downloader), feed.refresh(&downloader));
        assert_eq!(first.unwrap().outcome, RefreshOutcome::Published);
        assert_eq!(second.unwrap().outcome, RefreshOutcome::Published);
        assert_rules(&read, &["updated.example"], &["prior.example"]);

        let updater = feed.clone();
        let client = downloader.clone();
        let interrupted = tokio::spawn(async move { updater.refresh(&client).await });
        waiting.await.unwrap();
        interrupted.abort();
        assert!(interrupted.await.err().unwrap().is_cancelled());
        assert_eq!(
            feed.refresh(&downloader).await.unwrap().outcome,
            RefreshOutcome::NotModified
        );
        peer.await.unwrap();
        assert_rules(&read, &["updated.example"], &["prior.example"]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn core_feed_policy_runs_after_authority_and_before_recursive_work() {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};
    use tdns_engine::blocking::{CoreFeedPolicy, ReportSource};
    use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve};
    use tdns_transport::{ClientRequest, Ingress, Transport};
    use tdns_wire::datagram::{BlockingSoa, Datagram, ResponseCode};

    struct Authority;
    impl Lookup for Authority {
        async fn lookup(&self, request: &Datagram, _: Ingress) -> Option<Datagram> {
            (request.feed_name()?.as_str() == "local.blocked.example")
                .then(|| request.reply(ResponseCode::NoError, true, 1232))
        }
    }

    struct Resolver(Arc<AtomicU64>);
    impl Resolve for Resolver {
        async fn resolve(
            &self,
            request: &Datagram,
            _: Ingress,
            route: Option<ForwardRoute<'_>>,
        ) -> Option<Datagram> {
            assert!(route.is_none());
            self.0.fetch_add(1, Ordering::Relaxed);
            Some(request.reply(ResponseCode::NoError, true, 1232))
        }
    }

    let scratch = Scratch::new();
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = format!("http://{}/rules", peer.local_addr().unwrap())
        .parse()
        .unwrap();
    let provider = tokio::spawn(async move {
        reply(
            request(&peer, "/rules", None).await,
            "200 OK",
            Some(OLD),
            "||blocked.example^\n@@||allowed.blocked.example^\n",
        )
        .await;
    });
    let feed = ManagedFeed::open(source, scratch.0.join("list"), FORMAT, 1024).unwrap();
    let downloader = FeedDownloader::new(Duration::from_secs(3)).unwrap();
    assert_eq!(
        feed.refresh(&downloader).await.unwrap().outcome,
        RefreshOutcome::Published
    );
    provider.await.unwrap();
    let calls = Arc::new(AtomicU64::new(0));
    let dispatcher = Dispatcher::new(
        Authority,
        Resolver(calls.clone()),
        |ingress: Ingress| ingress.peer.ip().is_loopback(),
        1232,
    )
    .unwrap()
    .with_core_feed_policy(CoreFeedPolicy::new(
        vec![(feed.subscribe(), ReportSource::FeedId("rules".into()))],
        BlockingSoa::new("fixture.example", 30).unwrap(),
    ));
    let cases = [
        (
            "local.blocked.example.",
            true,
            "127.0.0.1:53001",
            ResponseCode::NoError,
            0,
        ),
        (
            "child.blocked.example.",
            true,
            "127.0.0.1:53002",
            ResponseCode::NXDomain,
            0,
        ),
        (
            "child.blocked.example.",
            false,
            "127.0.0.1:53003",
            ResponseCode::Refused,
            0,
        ),
        (
            "child.blocked.example.",
            true,
            "192.0.2.1:53004",
            ResponseCode::Refused,
            0,
        ),
        (
            "child.allowed.blocked.example.",
            true,
            "127.0.0.1:53005",
            ResponseCode::NoError,
            1,
        ),
        (
            "ordinary.example.",
            true,
            "127.0.0.1:53006",
            ResponseCode::NoError,
            1,
        ),
    ];
    for (name, rd, peer, response_code, entries) in cases {
        let before = calls.load(Ordering::Relaxed);
        let mut question = Message::new(500, MessageType::Query, OpCode::Query);
        question.metadata.recursion_desired = rd;
        question.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        let request = ClientRequest::new(
            Ingress {
                peer: peer.parse().unwrap(),
                proxy_peer: None,
                listener: "127.0.0.1:53".parse().unwrap(),
                transport: Transport::Udp,
                deadline: tokio::time::Instant::now() + Duration::from_secs(3),
            },
            question.to_vec().unwrap(),
        );
        let answer = Message::from_vec(&dispatcher.dispatch(request).await.unwrap()).unwrap();
        assert_eq!(answer.metadata.response_code, response_code, "{name}");
        assert_eq!(calls.load(Ordering::Relaxed) - before, entries, "{name}");
    }
}

#[tokio::test]
async fn cname_policy_matches_original_chain_and_client_reply() {
    use std::{net::Ipv4Addr, sync::atomic::AtomicUsize, time::UNIX_EPOCH};

    use hickory_proto::op::Message;
    use hickory_proto::rr::{
        Name, RData, Record,
        rdata::{A, CNAME},
    };
    use serde::Deserialize;
    use tdns_engine::blocking::{CoreFeedPolicy, ReportSource};
    use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve};
    use tdns_policy::refresh::{FeedCache, Fetch};
    use tdns_transport::feed::FeedUrl;
    use tdns_transport::{ClientRequest, Ingress, Transport};
    use tdns_wire::datagram::{BlockingSoa, Datagram, ResponseCode};
    use tokio::time::Instant;

    #[derive(Deserialize)]
    struct Inputs {
        server_domain: String,
        feed_url: String,
        chain: [String; 3],
        address: Ipv4Addr,
        ttl: u32,
        block_ttl: u32,
        udp_limit: u16,
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        name: String,
        id: u16,
        blocked: Option<String>,
        allowed: Option<String>,
    }

    #[derive(Deserialize)]
    struct Reference {
        packets: Vec<Packet>,
    }

    #[derive(Deserialize)]
    struct Packet {
        id: u16,
        test: String,
        query_hex: String,
        response_hex: String,
        peer_queries: Vec<String>,
    }

    fn from_hex(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    struct Authority;
    impl Lookup for Authority {
        async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
            None
        }
    }

    struct CompleteChain<'a> {
        answers: &'a [Record],
        entries: &'a AtomicUsize,
        udp_limit: u16,
    }

    impl Resolve for CompleteChain<'_> {
        async fn resolve(
            &self,
            query: &Datagram,
            _: Ingress,
            route: Option<ForwardRoute<'_>>,
        ) -> Option<Datagram> {
            assert!(route.is_none());
            self.entries.fetch_add(1, Ordering::Relaxed);
            let wire = query
                .reply(ResponseCode::NoError, true, self.udp_limit)
                .encode_public()
                .unwrap();
            let mut answer = Message::from_vec(&wire).unwrap();
            answer.answers.extend_from_slice(self.answers);
            Some(Datagram::decode(&answer.to_vec().unwrap()).unwrap())
        }
    }

    let inputs: Inputs =
        serde_json::from_str(include_str!("../../../evidence/s04/cname-inputs.json")).unwrap();
    let reference: Reference =
        serde_json::from_str(include_str!("../../../evidence/s04/cname-reference.json")).unwrap();
    assert_eq!(inputs.cases.len(), reference.packets.len());
    let [alias, middle, end] = inputs.chain.map(|name| Name::from_ascii(name).unwrap());
    let chain = [
        Record::from_rdata(alias, inputs.ttl, RData::CNAME(CNAME(middle.clone()))),
        Record::from_rdata(middle, inputs.ttl, RData::CNAME(CNAME(end.clone()))),
        Record::from_rdata(end, inputs.ttl, RData::A(A(inputs.address))),
    ];
    let scratch = Scratch::new();
    for (case, expected) in inputs.cases.iter().zip(reference.packets) {
        assert_eq!((case.id, &case.name), (expected.id, &expected.test));
        let path = scratch.0.join(case.id.to_string());
        let source: FeedUrl = inputs.feed_url.parse().unwrap();
        let mut synthetic = String::new();
        if let Some(blocked) = &case.blocked {
            synthetic.push_str(&format!("{blocked}\n"));
        }
        if let Some(allowed) = &case.allowed {
            synthetic.push_str(&format!("@@||{allowed}^\n"));
        }
        if !synthetic.is_empty() {
            let (mut cache, rejected) =
                FeedCache::open_for_source(path.clone(), FORMAT, 1024, source.digest()).unwrap();
            assert!(rejected.is_none());
            assert_eq!(
                cache
                    .refresh(
                        Fetch::Downloaded {
                            bytes: synthetic.as_bytes(),
                            last_modified: None,
                        },
                        UNIX_EPOCH,
                    )
                    .unwrap(),
                RefreshOutcome::Published
            );
        }
        let feed = ManagedFeed::open(source, path, FORMAT, 1024).unwrap();
        assert!(feed.rejected_cache().is_none());
        let entries = AtomicUsize::new(0);
        let dispatcher = Dispatcher::new(
            Authority,
            CompleteChain {
                answers: &chain,
                entries: &entries,
                udp_limit: inputs.udp_limit,
            },
            |_| true,
            inputs.udp_limit,
        )
        .unwrap()
        .with_core_feed_policy(
            CoreFeedPolicy::new(
                vec![(
                    feed.subscribe(),
                    ReportSource::PublicUrl(inputs.feed_url.clone()),
                )],
                BlockingSoa::new(&inputs.server_domain, inputs.block_ttl).unwrap(),
            )
            .with_reporting(true),
        );
        let answer = dispatcher
            .dispatch(ClientRequest::new(
                Ingress {
                    proxy_peer: None,
                    listener: "127.0.0.1:53".parse().unwrap(),
                    peer: "127.0.0.1:53001".parse().unwrap(),
                    transport: Transport::Udp,
                    deadline: Instant::now() + Duration::from_secs(2),
                },
                from_hex(&expected.query_hex),
            ))
            .await
            .unwrap();
        assert_eq!(
            entries.load(Ordering::Relaxed),
            usize::from(!expected.peer_queries.is_empty()),
            "resolver entry for {}",
            case.name
        );
        assert_eq!(
            Message::from_vec(&answer).unwrap(),
            Message::from_vec(&from_hex(&expected.response_hex)).unwrap(),
            "client response for {}",
            case.name
        );
    }
}
