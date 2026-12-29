mod support;

#[path = "feed_refresh/configuration.rs"]
mod configuration;

use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use support::Scratch;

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

#[tokio::test]
async fn s04_lists_001_configuration_change_discards_a_held_download_and_recovers() {
    timeout(Duration::from_secs(8), async {
        let scratch = Scratch::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let source = |path| format!("http://{address}/{path}").parse().unwrap();
        let feed = ManagedFeed::open(source("a"), scratch.0.join("feed"), FORMAT, 1024).unwrap();
        let rules = feed.subscribe();
        let downloader = FeedDownloader::new(Duration::from_secs(3)).unwrap();
        let refresh = feed.refresh(&downloader);
        tokio::pin!(refresh);
        let stream = tokio::select! {
            stream = request(&listener, "/a", None) => stream,
            _ = &mut refresh => panic!("download finished before peer replied"),
        };
        assert_eq!(
            feed.reconfigure(source("b"), FORMAT, true)
                .await
                .unwrap()
                .generation,
            2
        );
        // A -> B -> A cannot make the old A download current again.
        assert_eq!(
            feed.reconfigure(source("a"), FORMAT, true)
                .await
                .unwrap()
                .generation,
            3
        );
        reply(stream, "200 OK", Some(OLD), "obsolete.lab.example.com\n").await;
        assert_eq!(refresh.await.unwrap().outcome, RefreshOutcome::Superseded);
        assert!(rules.current().is_none());
        assert_eq!(feed.status().await.active_digest, None);
        let served = async {
            reply(
                request(&listener, "/a", None).await,
                "200 OK",
                Some(NEW),
                "current.lab.example.com\n",
            )
            .await;
        };
        let (result, ()) = tokio::join!(feed.refresh(&downloader), served);
        assert_eq!(result.unwrap().outcome, RefreshOutcome::Published);
        assert_rules(
            &rules,
            &["current.lab.example.com"],
            &["obsolete.lab.example.com"],
        );
        let digest = feed.status().await.active_digest;
        assert_eq!(
            feed.reconfigure(source("a"), FORMAT, false)
                .await
                .unwrap()
                .generation,
            4
        );
        assert!(rules.current().is_none());
        assert_eq!(
            feed.refresh(&downloader).await.unwrap().outcome,
            RefreshOutcome::Disabled
        );
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        assert_eq!(
            feed.reconfigure(source("a"), FORMAT, true)
                .await
                .unwrap()
                .generation,
            5
        );
        assert_eq!(
            feed.reconfigure(source("a"), FORMAT, true)
                .await
                .unwrap()
                .generation,
            5
        );
        assert_rules(
            &rules,
            &["current.lab.example.com"],
            &["obsolete.lab.example.com"],
        );
        assert_eq!(feed.status().await.active_digest, digest);
        let recovered =
            ManagedFeed::open(source("a"), scratch.0.join("feed"), FORMAT, 1024).unwrap();
        assert_eq!(recovered.status().await.active_digest, digest);
        assert_rules(
            &recovered.subscribe(),
            &["current.lab.example.com"],
            &["obsolete.lab.example.com"],
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s04_lists_001_parser_replacement_does_not_reinterpret_cached_bytes() {
    let scratch = Scratch::new();
    let source = || "http://127.0.0.1:9/feed".parse().unwrap();
    let feed = ManagedFeed::open(source(), scratch.0.join("feed"), FORMAT, 1024).unwrap();
    let read = feed.subscribe();
    let new_format = FeedFormat::Core(Action::Allow);
    assert_eq!(
        feed.reconfigure(source(), new_format, true)
            .await
            .unwrap()
            .generation,
        2
    );
    assert!(read.current().is_none());
    assert!(feed.status().await.active_digest.is_none());
    assert_eq!(
        feed.reconfigure(source(), new_format, true)
            .await
            .unwrap()
            .generation,
        2
    );
}

#[tokio::test]
async fn s04_lists_001_parser_replacement_supersedes_a_held_download() {
    timeout(Duration::from_secs(8), async {
        let scratch = Scratch::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let source = || format!("http://{address}/feed").parse().unwrap();
        let feed = ManagedFeed::open(source(), scratch.0.join("feed"), FORMAT, 1024).unwrap();
        let rules = feed.subscribe();
        let downloader = FeedDownloader::new(Duration::from_secs(3)).unwrap();

        let initial_response = async {
            reply(
                request(&listener, "/feed", None).await,
                "200 OK",
                Some(OLD),
                "old.lab.example.com\n",
            )
            .await;
        };
        assert_eq!(
            tokio::join!(feed.refresh(&downloader), initial_response)
                .0
                .unwrap()
                .outcome,
            RefreshOutcome::Published
        );
        assert_rules(
            &rules,
            &["old.lab.example.com"],
            &["obsolete.lab.example.com", "current.lab.example.com"],
        );

        let pending = feed.refresh(&downloader);
        tokio::pin!(pending);
        let held = tokio::select! {
            held = request(&listener, "/feed", Some(OLD)) => held,
            _ = &mut pending => panic!("refresh completed before peer replied"),
        };
        let allow_format = FeedFormat::Core(Action::Allow);
        assert_eq!(
            feed.reconfigure(source(), allow_format, true)
                .await
                .unwrap()
                .generation,
            2
        );
        assert!(rules.current().is_none());
        reply(held, "200 OK", Some(NEW), "obsolete.lab.example.com\n").await;
        assert_eq!(pending.await.unwrap().outcome, RefreshOutcome::Superseded);
        assert!(rules.current().is_none());
        assert_eq!(feed.status().await.active_digest, None);

        let current_response = async {
            reply(
                request(&listener, "/feed", None).await,
                "200 OK",
                Some(NEW),
                "current.lab.example.com\n",
            )
            .await;
        };
        assert_eq!(
            tokio::join!(feed.refresh(&downloader), current_response)
                .0
                .unwrap()
                .outcome,
            RefreshOutcome::Published
        );
        let current = rules.current().expect("new parser publication");
        assert!(
            current
                .find("current.lab.example.com", Action::Allow)
                .is_some(),
            "new parser should publish its allow rule"
        );
        assert!(
            current
                .find("obsolete.lab.example.com", Action::Allow)
                .is_none()
        );
        assert!(
            current
                .find("current.lab.example.com", Action::Block)
                .is_none()
        );

        let recovered =
            ManagedFeed::open(source(), scratch.0.join("feed"), allow_format, 1024).unwrap();
        let recovered_rules = recovered.subscribe().current().unwrap();
        assert!(
            recovered_rules
                .find("current.lab.example.com", Action::Allow)
                .is_some()
        );
        assert!(
            recovered_rules
                .find("obsolete.lab.example.com", Action::Allow)
                .is_none()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s04_lists_001_disable_supersedes_a_held_download_and_reenable_restores_accepted_rules() {
    timeout(Duration::from_secs(8), async {
        let scratch = Scratch::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let source = || format!("http://{address}/feed").parse().unwrap();
        let feed = ManagedFeed::open(source(), scratch.0.join("feed"), FORMAT, 1024).unwrap();
        let rules = feed.subscribe();
        let downloader = FeedDownloader::new(Duration::from_secs(3)).unwrap();

        let initial_response = async {
            reply(
                request(&listener, "/feed", None).await,
                "200 OK",
                Some(OLD),
                "accepted.lab.example.com\n",
            )
            .await;
        };
        assert_eq!(
            tokio::join!(feed.refresh(&downloader), initial_response)
                .0
                .unwrap()
                .outcome,
            RefreshOutcome::Published
        );
        let accepted_digest = feed.status().await.active_digest;
        assert!(accepted_digest.is_some());

        let pending = feed.refresh(&downloader);
        tokio::pin!(pending);
        let held = tokio::select! {
            held = request(&listener, "/feed", Some(OLD)) => held,
            _ = &mut pending => panic!("refresh completed before peer replied"),
        };
        assert_eq!(
            feed.reconfigure(source(), FORMAT, false)
                .await
                .unwrap()
                .generation,
            2
        );
        assert!(rules.current().is_none());
        reply(held, "200 OK", Some(NEW), "obsolete.lab.example.com\n").await;
        assert_eq!(pending.await.unwrap().outcome, RefreshOutcome::Superseded);
        assert!(rules.current().is_none());
        assert_eq!(feed.status().await.active_digest, accepted_digest);
        assert_eq!(
            feed.refresh(&downloader).await.unwrap().outcome,
            RefreshOutcome::Disabled
        );
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "disabled refresh must not open another HTTP connection"
        );

        assert_eq!(
            feed.reconfigure(source(), FORMAT, true)
                .await
                .unwrap()
                .generation,
            3
        );
        assert_eq!(feed.status().await.active_digest, accepted_digest);
        assert_rules(
            &rules,
            &["accepted.lab.example.com"],
            &["obsolete.lab.example.com", "current.lab.example.com"],
        );

        let current_response = async {
            reply(
                request(&listener, "/feed", Some(OLD)).await,
                "200 OK",
                Some(NEW),
                "current.lab.example.com\n",
            )
            .await;
        };
        assert_eq!(
            tokio::join!(feed.refresh(&downloader), current_response)
                .0
                .unwrap()
                .outcome,
            RefreshOutcome::Published
        );
        assert_rules(
            &rules,
            &["current.lab.example.com"],
            &["accepted.lab.example.com", "obsolete.lab.example.com"],
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s04_lists_001_replacement_url_uses_its_own_validator_rules_and_recovery_file() {
    timeout(Duration::from_secs(8), async {
        let scratch = Scratch::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let source = |path| format!("http://{address}/{path}").parse().unwrap();
        let feed = ManagedFeed::open(source("a"), scratch.0.join("feed"), FORMAT, 1024).unwrap();
        let read = feed.subscribe();
        let downloader = FeedDownloader::new(Duration::from_secs(3)).unwrap();
        let serve = async {
            reply(
                request(&listener, "/a", None).await,
                "200 OK",
                Some(OLD),
                "old.lab.example.com\n",
            )
            .await;
        };
        assert_eq!(
            tokio::join!(feed.refresh(&downloader), serve)
                .0
                .unwrap()
                .outcome,
            RefreshOutcome::Published
        );
        let pending = feed.refresh(&downloader);
        tokio::pin!(pending);
        let held = tokio::select! {
            held = request(&listener,"/a",Some(OLD)) => held,
            _ = &mut pending => panic!("refresh completed before response"),
        };
        feed.reconfigure(source("b"), FORMAT, true).await.unwrap();
        assert!(read.current().is_none());
        reply(held, "200 OK", Some(NEW), "obsolete.lab.example.com\n").await;
        assert_eq!(pending.await.unwrap().outcome, RefreshOutcome::Superseded);
        let serve = async {
            reply(
                request(&listener, "/b", None).await,
                "200 OK",
                Some(NEW),
                "replacement.lab.example.com\n",
            )
            .await;
        };
        assert_eq!(
            tokio::join!(feed.refresh(&downloader), serve)
                .0
                .unwrap()
                .outcome,
            RefreshOutcome::Published
        );
        assert_rules(
            &read,
            &["replacement.lab.example.com"],
            &["old.lab.example.com", "obsolete.lab.example.com"],
        );
        let recovered =
            ManagedFeed::open(source("b"), scratch.0.join("feed"), FORMAT, 1024).unwrap();
        assert_rules(
            &recovered.subscribe(),
            &["replacement.lab.example.com"],
            &["old.lab.example.com", "obsolete.lab.example.com"],
        );
        // The separate A recovery file keeps its last accepted generation.
        let recovered =
            ManagedFeed::open(source("a"), scratch.0.join("feed"), FORMAT, 1024).unwrap();
        assert_rules(
            &recovered.subscribe(),
            &["old.lab.example.com"],
            &["obsolete.lab.example.com"],
        );
    })
    .await
    .unwrap();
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
        assert_eq!(a.status().await.last_fetch_attempt, None);
        assert_eq!(a.status().await.last_successful_publication, None);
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
            assert!(report.status.last_fetch_attempt.is_some());
            assert!(report.status.last_successful_publication.is_some());
            assert!(report.status.active_digest.is_some());
            assert!(!report.status.publication_pending_sync);
            assert_eq!(feed.status().await, report.status);
        }
        let a_published = a.status().await;
        let b_published = b.status().await;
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
        assert!(failed.status.last_fetch_attempt.is_some());
        assert_eq!(failed.status.last_successful_publication, b_published.last_successful_publication);
        assert_eq!(failed.status.active_digest, b_published.active_digest);
        assert!(!failed.status.publication_pending_sync);
        assert_eq!(changed.outcome, RefreshOutcome::Published);
        assert_ne!(changed.status.active_digest, a_published.active_digest);
        assert_rules(&a_reader, &["a-new.lab.example.com", "shared.lab.example.com"], &["a-old.lab.example.com"]);
        let invalid = b.refresh(&downloader).await.unwrap();
        assert_eq!(invalid.outcome, RefreshOutcome::NoUsableRules);
        assert_eq!(invalid.status.last_successful_publication, b_published.last_successful_publication);
        assert_eq!(invalid.status.active_digest, b_published.active_digest);
        assert!(!invalid.status.publication_pending_sync);
        let unchanged = b.refresh(&downloader).await.unwrap();
        assert_eq!(unchanged.outcome, RefreshOutcome::NotModified);
        assert_eq!(unchanged.status.last_successful_publication, b_published.last_successful_publication);
        assert_eq!(unchanged.status.active_digest, b_published.active_digest);
        assert!(!unchanged.status.publication_pending_sync);
        assert!(unchanged.status.to_string().contains("last_fetch_attempt="));
        assert!(unchanged.status.to_string().contains("last_successful_publication="));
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

#[tokio::test]
#[ignore = "fresh-process recovery probe launched by the Q022 loopback test"]
async fn q022_restart_probe() -> io::Result<()> {
    let directory = PathBuf::from(std::env::var_os(CACHE_PATH).expect("probe directory"));
    let address = std::env::var(PEER_ADDR).expect("probe peer address");
    let source = |feed| format!("http://{address}/{feed}").parse().unwrap();
    let a = ManagedFeed::open(source("a"), directory.join("a"), FORMAT, 1024)?;
    let b = ManagedFeed::open(source("b"), directory.join("b"), FORMAT, 1024)?;
    for feed in [&a, &b] {
        let status = feed.status().await;
        assert_eq!(status.last_fetch_attempt, None);
        assert!(status.last_successful_publication.is_some());
        assert!(status.active_digest.is_some());
        assert!(!status.publication_pending_sync);
    }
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
