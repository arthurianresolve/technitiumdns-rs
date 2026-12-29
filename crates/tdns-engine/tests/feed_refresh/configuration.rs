//! Q047: a held response belongs to the parser and enable generation that fetched it.

use super::*;
use tdns_transport::feed::FeedUrl;

struct PublishedFeed {
    scratch: Scratch,
    listener: TcpListener,
    feed: ManagedFeed,
    rules: FeedRules,
    downloader: FeedDownloader,
}

impl PublishedFeed {
    async fn new() -> Self {
        let scratch = Scratch::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = format!("http://{}/rules", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let feed = ManagedFeed::open(source, scratch.0.join("feed"), FORMAT, 1024).unwrap();
        let rules = feed.subscribe();
        let downloader = FeedDownloader::new(Duration::from_secs(3)).unwrap();
        let serve = async {
            reply(
                request(&listener, "/rules", None).await,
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
        Self {
            scratch,
            listener,
            feed,
            rules,
            downloader,
        }
    }

    fn source(&self) -> FeedUrl {
        format!("http://{}/rules", self.listener.local_addr().unwrap())
            .parse()
            .unwrap()
    }

    fn reopen(&self, format: FeedFormat) -> ManagedFeed {
        ManagedFeed::open(self.source(), self.scratch.0.join("feed"), format, 1024).unwrap()
    }

    async fn reconfigure(&self, format: FeedFormat, enabled: bool) -> u64 {
        self.feed
            .reconfigure(self.source(), format, enabled)
            .await
            .unwrap()
            .generation
    }

    async fn verify_old_validator(&self) {
        let serve = async {
            reply(
                request(&self.listener, "/rules", Some(OLD)).await,
                "304 Not Modified",
                None,
                "",
            )
            .await;
        };
        let (refresh, ()) = tokio::join!(self.feed.refresh(&self.downloader), serve);
        let refresh = refresh.unwrap();
        assert_eq!(refresh.outcome, RefreshOutcome::NotModified);
        assert!(refresh.fetch_error.is_none());
        assert_rules(
            &self.rules,
            &["old.lab.example.com"],
            &["obsolete.lab.example.com"],
        );
    }

    async fn publish_current(&self) {
        let serve = async {
            reply(
                request(&self.listener, "/rules", Some(OLD)).await,
                "200 OK",
                Some(NEW),
                "current.lab.example.com\n",
            )
            .await;
        };
        let (refresh, ()) = tokio::join!(self.feed.refresh(&self.downloader), serve);
        assert_eq!(refresh.unwrap().outcome, RefreshOutcome::Published);
        assert_rules(
            &self.rules,
            &["current.lab.example.com"],
            &["old.lab.example.com", "obsolete.lab.example.com"],
        );
        assert_rules(
            &self.reopen(FORMAT).subscribe(),
            &["current.lab.example.com"],
            &["old.lab.example.com", "obsolete.lab.example.com"],
        );
    }
}

#[tokio::test]
async fn s04_lists_001_queued_refresh_uses_the_configuration_after_the_held_response() {
    timeout(Duration::from_secs(8), async {
        for mode in ["parser", "parser-aba", "disabled", "enabled-aba", "unchanged"] {
            let fixture = PublishedFeed::new().await;
            let pending = fixture.feed.refresh(&fixture.downloader);
            tokio::pin!(pending);
            let held = tokio::select! {
                held = request(&fixture.listener, "/rules", Some(OLD)) => held,
                _ = &mut pending => panic!("refresh completed before {mode} edit"),
            };
            let allow = FeedFormat::Core(Action::Allow);
            match mode {
                "parser" | "parser-aba" => {
                    fixture.reconfigure(allow, true).await;
                    if mode == "parser-aba" {
                        fixture.reconfigure(FORMAT, true).await;
                    }
                }
                "disabled" | "enabled-aba" => {
                    fixture.reconfigure(FORMAT, false).await;
                    if mode == "enabled-aba" {
                        fixture.reconfigure(FORMAT, true).await;
                    }
                }
                _ => {
                    assert_eq!(fixture.reconfigure(FORMAT, true).await, 1);
                }
            }
            let queued = fixture.feed.refresh(&fixture.downloader);
            tokio::pin!(queued);
            // Same-feed refreshes serialize even after a configuration edit.
            tokio::select! {
                _ = &mut queued => panic!("queued {mode} refresh bypassed the held request"),
                _ = fixture.listener.accept() => panic!("queued {mode} refresh opened an early connection"),
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            reply(held, "200 OK", Some(NEW), "obsolete.lab.example.com\n").await;
            assert_eq!(
                pending.await.unwrap().outcome,
                if mode == "unchanged" {
                    RefreshOutcome::Published
                } else {
                    RefreshOutcome::Superseded
                }
            );
            if mode == "disabled" {
                assert_eq!(queued.await.unwrap().outcome, RefreshOutcome::Disabled);
                assert!(fixture.rules.current().is_none());
                assert!(
                    timeout(Duration::from_millis(50), fixture.listener.accept())
                        .await
                        .is_err()
                );
                fixture.reconfigure(FORMAT, true).await;
                fixture.publish_current().await;
                continue;
            }
            let format = if mode == "parser" { allow } else { FORMAT };
            let action = if mode == "parser" { Action::Allow } else { Action::Block };
            let validator = match mode {
                "parser" => None,
                "unchanged" => Some(NEW),
                _ => Some(OLD),
            };
            let serve = async {
                reply(
                    request(&fixture.listener, "/rules", validator).await,
                    "200 OK",
                    Some(NEW),
                    "current.lab.example.com\n",
                )
                .await;
            };
            assert_eq!(
                tokio::join!(&mut queued, serve).0.unwrap().outcome,
                RefreshOutcome::Published
            );
            for rules in [fixture.rules.current(), fixture.reopen(format).subscribe().current()] {
                let rules = rules.expect("current queued publication");
                assert!(rules.find("current.lab.example.com", action).is_some());
                assert!(rules.find("obsolete.lab.example.com", Action::Allow).is_none());
                assert!(rules.find("obsolete.lab.example.com", Action::Block).is_none());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s04_lists_001_parser_replacement_supersedes_a_held_download() {
    timeout(Duration::from_secs(8), async {
        let fixture = PublishedFeed::new().await;
        let accepted = fixture.feed.status().await;
        let pending = fixture.feed.refresh(&fixture.downloader);
        tokio::pin!(pending);
        let held = tokio::select! {
            held = request(&fixture.listener, "/rules", Some(OLD)) => held,
            _ = &mut pending => panic!("refresh completed before the parser edit"),
        };
        let allow = FeedFormat::Core(Action::Allow);
        assert_eq!(fixture.reconfigure(allow, true).await, 2);
        assert!(fixture.rules.current().is_none());
        reply(held, "200 OK", Some(NEW), "obsolete.lab.example.com\n").await;
        assert_eq!(pending.await.unwrap().outcome, RefreshOutcome::Superseded);
        assert!(fixture.feed.status().await.active_digest.is_none());
        assert!(fixture.reopen(allow).subscribe().current().is_none());
        let block = fixture.reopen(FORMAT);
        assert_eq!(block.status().await.active_digest, accepted.active_digest);
        assert_rules(
            &block.subscribe(),
            &["old.lab.example.com"],
            &["obsolete.lab.example.com"],
        );

        let serve = async {
            reply(
                request(&fixture.listener, "/rules", None).await,
                "200 OK",
                Some(NEW),
                "current.lab.example.com\n",
            )
            .await;
        };
        assert_eq!(
            tokio::join!(fixture.feed.refresh(&fixture.downloader), serve)
                .0
                .unwrap()
                .outcome,
            RefreshOutcome::Published
        );
        let current = fixture.rules.current().expect("new parser publication");
        assert!(
            current
                .find("current.lab.example.com", Action::Allow)
                .is_some()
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
        let restored = fixture.reopen(allow);
        let rules = restored.subscribe().current().unwrap();
        assert!(
            rules
                .find("current.lab.example.com", Action::Allow)
                .is_some()
        );
        assert!(
            rules
                .find("current.lab.example.com", Action::Block)
                .is_none()
        );
        assert!(
            rules
                .find("obsolete.lab.example.com", Action::Allow)
                .is_none()
        );
        assert_eq!(
            fixture.reopen(FORMAT).status().await.active_digest,
            accepted.active_digest
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s04_lists_001_parser_aba_does_not_revive_a_held_response() {
    timeout(Duration::from_secs(8), async {
        let fixture = PublishedFeed::new().await;
        let accepted = fixture.feed.status().await;
        let pending = fixture.feed.refresh(&fixture.downloader);
        tokio::pin!(pending);
        let held = tokio::select! {
            held = request(&fixture.listener, "/rules", Some(OLD)) => held,
            _ = &mut pending => panic!("refresh completed before the parser edits"),
        };
        assert_eq!(
            fixture
                .reconfigure(FeedFormat::Core(Action::Allow), true)
                .await,
            2
        );
        assert_eq!(fixture.reconfigure(FORMAT, true).await, 3);
        reply(held, "200 OK", Some(NEW), "obsolete.lab.example.com\n").await;
        assert_eq!(pending.await.unwrap().outcome, RefreshOutcome::Superseded);
        assert_eq!(
            fixture.feed.status().await.active_digest,
            accepted.active_digest
        );
        fixture.verify_old_validator().await;
        assert_eq!(
            fixture
                .reopen(FORMAT)
                .status()
                .await
                .last_successful_publication,
            accepted.last_successful_publication
        );
    })
    .await
    .unwrap();
}

async fn enable_edit_trial(reenable_while_held: bool) {
    timeout(Duration::from_secs(8), async {
        let fixture = PublishedFeed::new().await;
        let accepted = fixture.feed.status().await;
        let pending = fixture.feed.refresh(&fixture.downloader);
        tokio::pin!(pending);
        let held = tokio::select! {
            held = request(&fixture.listener, "/rules", Some(OLD)) => held,
            _ = &mut pending => panic!("refresh completed before the enable edit"),
        };
        assert_eq!(fixture.reconfigure(FORMAT, false).await, 2);
        assert!(fixture.rules.current().is_none());
        if reenable_while_held {
            assert_eq!(fixture.reconfigure(FORMAT, true).await, 3);
        }
        reply(held, "200 OK", Some(NEW), "obsolete.lab.example.com\n").await;
        assert_eq!(pending.await.unwrap().outcome, RefreshOutcome::Superseded);
        assert_eq!(
            fixture.feed.status().await.active_digest,
            accepted.active_digest
        );
        if !reenable_while_held {
            assert!(fixture.rules.current().is_none());
            assert_eq!(
                fixture
                    .feed
                    .refresh(&fixture.downloader)
                    .await
                    .unwrap()
                    .outcome,
                RefreshOutcome::Disabled
            );
            assert!(
                timeout(Duration::from_millis(50), fixture.listener.accept())
                    .await
                    .is_err()
            );
            assert_eq!(fixture.reconfigure(FORMAT, true).await, 3);
        }
        fixture.verify_old_validator().await;
        assert_eq!(
            fixture.reopen(FORMAT).status().await.active_digest,
            accepted.active_digest
        );
        fixture.publish_current().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s04_lists_001_disable_supersedes_a_held_download_and_reenable_restores_accepted_rules() {
    enable_edit_trial(false).await;
}

#[tokio::test]
async fn s04_lists_001_enable_aba_does_not_revive_a_held_response() {
    enable_edit_trial(true).await;
}

#[tokio::test]
async fn s04_lists_001_identical_configuration_keeps_a_held_response_current() {
    timeout(Duration::from_secs(8), async {
        let fixture = PublishedFeed::new().await;
        let pending = fixture.feed.refresh(&fixture.downloader);
        tokio::pin!(pending);
        let held = tokio::select! {
            held = request(&fixture.listener, "/rules", Some(OLD)) => held,
            _ = &mut pending => panic!("refresh completed before the unchanged configuration"),
        };
        assert_eq!(fixture.reconfigure(FORMAT, true).await, 1);
        reply(held, "200 OK", Some(NEW), "current.lab.example.com\n").await;
        assert_eq!(pending.await.unwrap().outcome, RefreshOutcome::Published);
        assert_rules(
            &fixture.rules,
            &["current.lab.example.com"],
            &["old.lab.example.com"],
        );
    })
    .await
    .unwrap();
}
