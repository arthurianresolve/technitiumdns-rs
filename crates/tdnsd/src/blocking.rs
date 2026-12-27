//! Activation and runtime scheduling of DNS blocking feeds.

mod advanced;
pub(crate) mod check;

use std::collections::HashMap;
use std::fs::{DirBuilder, File};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use tdns_config::blocking::{
    AdvancedFeedFormat, BlockingConfig, FeedAction, FeedFormat as ConfigFeedFormat,
};
use tdns_engine::blocking::{AdvancedPolicy, CoreFeedPolicy, ReportSource};
use tdns_engine::feeds::{FeedRules, ManagedFeed};
use tdns_policy::refresh::RefreshOutcome;
use tdns_policy::{Action, FeedFormat};
use tdns_transport::feed::{FeedDownloader, FeedUrl};
use tdns_wire::datagram::BlockingSoa;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::wait_for_shutdown;

use advanced::PreparedPolicy;

const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;
const MAX_FETCHES: usize = 4;
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) struct ActivePolicy {
    pub(crate) core: Option<CoreFeedPolicy>,
    pub(crate) advanced: Option<AdvancedPolicy>,
    pub(crate) clients: Vec<IpNet>,
}

pub(crate) struct Service {
    snapshot: Snapshot,
    downloader: FeedDownloader,
}

enum LoadMode {
    Serve,
    Inspect,
}

struct Snapshot {
    policy: ActivePolicy,
    feeds: Vec<(String, ManagedFeed)>,
    interval: Duration,
}

impl Snapshot {
    fn load(path: &Path, mode: LoadMode) -> io::Result<Self> {
        let config = BlockingConfig::read(File::open(path)?)?;
        let authority = BlockingSoa::new(&config.server_name, config.ttl)
            .map_err(|_| invalid("invalid blocking server name"))?;
        let mut sources = Vec::with_capacity(config.feeds.len());
        for source in config.feeds {
            let format = feed_format(source.format);
            let url = source.url.parse::<FeedUrl>().map_err(invalid)?;
            let report = match source.report_url {
                Some(text) => {
                    let label = text.parse::<FeedUrl>().map_err(invalid)?;
                    let label = label.report_label().ok_or_else(||
                        invalid("blocking report URL must be at most 1024 bytes and have no query string"))?;
                    ReportSource::PublicUrl {
                        feed_id: source.id.clone(),
                        url: label.to_owned(),
                    }
                }
                None => ReportSource::FeedId(source.id.clone()),
            };
            sources.push((source.id, url, format, report));
        }
        let advanced = config.advanced.map(PreparedPolicy::compile).transpose()?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let cache = parent.join(config.cache_directory);
        if matches!(mode, LoadMode::Serve) && !sources.is_empty() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&cache)?;
        }
        let mut feeds = Vec::with_capacity(sources.len());
        let mut core = Vec::new();
        let mut scoped = HashMap::new();
        for (id, url, format, report) in sources {
            let feed = ManagedFeed::open(url, cache.join(&id), format, MAX_FEED_BYTES)?;
            if matches!(mode, LoadMode::Serve)
                && let Some(error) = feed.rejected_cache()
            {
                eprintln!("tdnsd: blocking feed {id} rejected its cached file: {error}");
            }
            let subscription = (feed.subscribe(), report);
            if matches!(format, FeedFormat::Core(_)) {
                core.push(subscription);
            } else {
                scoped.insert(id.clone(), subscription);
            }
            feeds.push((id, feed));
        }
        let advanced = advanced
            .map(|groups| groups.activate(&scoped, authority.clone()))
            .transpose()?;
        let core = (!core.is_empty())
            .then(|| CoreFeedPolicy::new(core, authority).with_reporting(config.reporting));
        Ok(Self {
            policy: ActivePolicy {
                clients: config.clients,
                core,
                advanced,
            },
            feeds,
            interval: config.interval,
        })
    }
}

impl Service {
    pub(crate) fn load(path: &Path) -> io::Result<Self> {
        Ok(Self {
            snapshot: Snapshot::load(path, LoadMode::Serve)?,
            downloader: FeedDownloader::new(FETCH_TIMEOUT).map_err(io::Error::other)?,
        })
    }

    pub(crate) fn start(
        self,
        services: &mut JoinSet<io::Result<()>>,
        stop: watch::Receiver<bool>,
    ) -> ActivePolicy {
        let downloader = Arc::new(self.downloader);
        let permits = Arc::new(Semaphore::new(MAX_FETCHES));
        for (id, feed) in self.snapshot.feeds {
            let downloader = Arc::clone(&downloader);
            let permits = Arc::clone(&permits);
            let stop = stop.clone();
            let interval = self.snapshot.interval;
            services.spawn(async move {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(stop) => Ok(()),
                    result = refresh(&id, &feed, &downloader, &permits, interval) => result,
                }
            });
        }
        self.snapshot.policy
    }
}

fn feed_format(format: ConfigFeedFormat) -> FeedFormat {
    let action = |value| match value {
        FeedAction::Block => Action::Block,
        FeedAction::Allow => Action::Allow,
    };
    match format {
        ConfigFeedFormat::Core(mode) => FeedFormat::Core(action(mode)),
        ConfigFeedFormat::Advanced(AdvancedFeedFormat::Hosts(mode)) => {
            FeedFormat::AdvancedHosts(action(mode))
        }
        ConfigFeedFormat::Advanced(AdvancedFeedFormat::Regex(mode)) => {
            FeedFormat::AdvancedRegex(action(mode))
        }
        ConfigFeedFormat::Advanced(AdvancedFeedFormat::Adblock) => FeedFormat::AdvancedAdblock,
    }
}

type Subscriptions = HashMap<String, (FeedRules, ReportSource)>;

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
    eprintln!("tdnsd: blocking feed {id}: {}", feed.status().await);
    let mut timer = interval_at(Instant::now() + delay, period);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        let _permit = permits.acquire().await.map_err(io::Error::other)?;
        let status = match feed.refresh(downloader).await {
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
                report.status
            }
            Err(error) => {
                eprintln!("tdnsd: blocking feed {id}: {error}");
                feed.status().await
            }
        };
        eprintln!("tdnsd: blocking feed {id}: {status}");
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}
