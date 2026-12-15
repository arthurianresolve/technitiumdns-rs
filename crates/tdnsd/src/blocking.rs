//! Operator configuration and runtime scheduling of core DNS blocking feeds.

use std::collections::HashSet;
use std::fs::{DirBuilder, File};
use std::io::{self, Read};
use std::num::NonZeroU32;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use serde::Deserialize;
use tdns_engine::blocking::{CoreFeedPolicy, ReportSource};
use tdns_engine::feeds::ManagedFeed;
use tdns_policy::refresh::RefreshOutcome;
use tdns_policy::{Action, FeedFormat};
use tdns_transport::feed::{FeedDownloader, FeedUrl};
use tdns_wire::datagram::BlockingSoa;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::wait_for_shutdown;

const MAX_CONFIG_BYTES: u64 = 128 * 1024;
const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;
const MAX_FEEDS: usize = 32;
const MAX_FETCHES: usize = 4;
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    cache_directory: PathBuf,
    #[serde(default = "default_server_name")]
    server_name: String,
    #[serde(default = "default_ttl")]
    ttl: u32,
    #[serde(default = "default_refresh")]
    refresh_seconds: NonZeroU32,
    #[serde(default = "loopback_clients")]
    clients: Vec<String>,
    #[serde(default)]
    reporting: bool,
    feeds: Vec<Source>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    id: String,
    url: String,
    report_url: Option<String>,
    #[serde(default)]
    mode: Mode,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    Block,
    Allow,
}

fn default_server_name() -> String {
    "localhost".into()
}

fn default_ttl() -> u32 {
    30
}

fn default_refresh() -> NonZeroU32 {
    NonZeroU32::new(86400).unwrap()
}

fn loopback_clients() -> Vec<String> {
    vec!["127.0.0.0/8".into(), "::1/128".into()]
}

pub(crate) struct ActivePolicy {
    pub(crate) blocking: CoreFeedPolicy,
    pub(crate) clients: Vec<IpNet>,
}

pub(crate) struct Service {
    policy: ActivePolicy,
    feeds: Vec<(String, ManagedFeed)>,
    downloader: FeedDownloader,
    interval: Duration,
}

impl Service {
    pub(crate) fn load(path: &Path) -> io::Result<Self> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(invalid("blocking configuration exceeds 128 KiB"));
        }
        let config: Config = serde_json::from_slice(&bytes).map_err(|error| {
            invalid(format!(
                "invalid blocking configuration at line {} column {}",
                error.line(),
                error.column()
            ))
        })?;
        if config.feeds.is_empty() || config.feeds.len() > MAX_FEEDS {
            return Err(invalid("blocking configuration requires 1 to 32 feeds"));
        }
        if config.cache_directory.as_os_str().is_empty() {
            return Err(invalid("blocking cache directory is empty"));
        }
        let clients = config
            .clients
            .iter()
            .map(|network| {
                network
                    .parse::<IpNet>()
                    .map_err(|_| invalid("invalid blocking client network"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let authority = BlockingSoa::new(&config.server_name, config.ttl)
            .map_err(|_| invalid("invalid blocking server name"))?;
        let mut ids = HashSet::new();
        let mut sources = Vec::with_capacity(config.feeds.len());
        for source in config.feeds {
            if source.id.is_empty()
                || source.id.len() > 32
                || !source
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                || !ids.insert(source.id.clone())
            {
                return Err(invalid(
                    "blocking feed IDs must be unique and contain 1 to 32 letters, digits, hyphens or underscores",
                ));
            }
            let url = source.url.parse::<FeedUrl>().map_err(invalid)?;
            let report = match source.report_url {
                Some(text) => {
                    let label = text.parse::<FeedUrl>().map_err(invalid)?;
                    let label = label.report_label().ok_or_else(||
                        invalid("blocking report URL must be at most 1024 bytes and have no query string"))?;
                    ReportSource::PublicUrl(label.to_owned())
                }
                None => ReportSource::FeedId(source.id.clone()),
            };
            let format = FeedFormat::Core(match source.mode {
                Mode::Block => Action::Block,
                Mode::Allow => Action::Allow,
            });
            sources.push((source.id, url, format, report));
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let cache = parent.join(config.cache_directory);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cache)?;
        let mut feeds = Vec::with_capacity(sources.len());
        let mut readers = Vec::with_capacity(sources.len());
        for (id, url, format, report) in sources {
            let feed = ManagedFeed::open(url, cache.join(&id), format, MAX_FEED_BYTES)?;
            if let Some(error) = feed.rejected_cache() {
                eprintln!("tdnsd: blocking feed {id} rejected its cached file: {error}");
            }
            readers.push((feed.subscribe(), report));
            feeds.push((id, feed));
        }
        let downloader = FeedDownloader::new(FETCH_TIMEOUT).map_err(io::Error::other)?;
        Ok(Self {
            policy: ActivePolicy {
                clients,
                blocking: CoreFeedPolicy::new(readers, authority).with_reporting(config.reporting),
            },
            feeds,
            downloader,
            interval: Duration::from_secs(u64::from(config.refresh_seconds.get())),
        })
    }

    pub(crate) fn start(
        self,
        services: &mut JoinSet<io::Result<()>>,
        stop: watch::Receiver<bool>,
    ) -> ActivePolicy {
        let downloader = Arc::new(self.downloader);
        let permits = Arc::new(Semaphore::new(MAX_FETCHES));
        for (id, feed) in self.feeds {
            let downloader = Arc::clone(&downloader);
            let permits = Arc::clone(&permits);
            let stop = stop.clone();
            let interval = self.interval;
            services.spawn(async move {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(stop) => Ok(()),
                    result = refresh(&id, &feed, &downloader, &permits, interval) => result,
                }
            });
        }
        self.policy
    }
}

async fn refresh(
    id: &str,
    feed: &ManagedFeed,
    downloader: &FeedDownloader,
    permits: &Semaphore,
    period: Duration,
) -> io::Result<()> {
    let delay = match feed.accepted_at().await {
        Some(at) => period.saturating_sub(SystemTime::now().duration_since(at).unwrap_or_default()),
        None => Duration::ZERO,
    };
    let mut timer = interval_at(Instant::now() + delay, period);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        let _permit = permits.acquire().await.map_err(io::Error::other)?;
        match feed.refresh(downloader).await {
            Ok(report) => {
                if let Some(error) = report.fetch_error {
                    eprintln!("tdnsd: blocking feed {id}: {error}");
                } else if matches!(
                    report.outcome,
                    RefreshOutcome::NoUsableRules
                        | RefreshOutcome::MissingCachedFeed
                        | RefreshOutcome::Rejected(_)
                ) {
                    eprintln!("tdnsd: blocking feed {id}: {:?}", report.outcome);
                }
            }
            Err(error) => eprintln!("tdnsd: blocking feed {id}: {error}"),
        }
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}
