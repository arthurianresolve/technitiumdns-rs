//! Feed refresh and publication across the transport and policy boundaries.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use tdns_policy::refresh::{FeedCache, Fetch, RefreshOutcome};
use tdns_policy::{DomainZones, FeedError, FeedFormat};
use tdns_transport::feed::{FeedDownload, FeedDownloader, FeedFetchError, FeedUrl};
use tokio::sync::{Mutex, watch};

pub struct FeedRefresh {
    pub outcome: RefreshOutcome,
    pub fetch_error: Option<FeedFetchError>,
}

/// Coordinates one configured feed. Each feed has its own sequential writer.
pub struct ManagedFeed {
    source: FeedUrl,
    writer: Arc<Mutex<FeedCache>>,
    readers: watch::Sender<Option<Arc<DomainZones>>>,
    rejected_cache: Option<io::Error>,
}

impl ManagedFeed {
    pub fn open(
        source: FeedUrl,
        path: PathBuf,
        format: FeedFormat,
        byte_limit: usize,
    ) -> io::Result<Self> {
        let (cache, rejected_cache) =
            FeedCache::open_for_source(path, format, byte_limit, source.digest())?;
        let (readers, _) = watch::channel(cache.published().map(|feed| Arc::clone(feed.rules())));
        Ok(Self {
            source,
            writer: Arc::new(Mutex::new(cache)),
            readers,
            rejected_cache,
        })
    }

    pub fn rejected_cache(&self) -> Option<&io::Error> {
        self.rejected_cache.as_ref()
    }

    pub async fn accepted_at(&self) -> Option<SystemTime> {
        self.writer
            .lock()
            .await
            .published()
            .map(|feed| feed.accepted_at())
    }

    /// Readers can clone the current immutable rules without waiting for HTTP or disk work.
    pub fn subscribe(&self) -> FeedRules {
        FeedRules(self.readers.subscribe())
    }

    pub async fn refresh(&self, downloader: &FeedDownloader) -> io::Result<FeedRefresh> {
        let mut writer = Arc::clone(&self.writer).lock_owned().await;
        let validator = writer.published().and_then(|feed| feed.last_modified());
        let downloaded = downloader
            .fetch(&self.source, validator, writer.byte_limit())
            .await;
        let checked_at = SystemTime::now();
        let readers = self.readers.clone();
        // After staging starts, keep the writer until the file and published rules agree.
        tokio::task::spawn_blocking(move || {
            let fetch = match &downloaded {
                Ok(FeedDownload::NotModified) => Fetch::NotModified,
                Ok(FeedDownload::Downloaded {
                    bytes,
                    last_modified,
                }) => Fetch::Downloaded {
                    bytes,
                    last_modified: *last_modified,
                },
                Err(FeedFetchError::TooLarge) => Fetch::Rejected(FeedError::TooLarge),
                Err(_) => Fetch::Failed,
            };
            let outcome = writer.refresh(fetch, checked_at)?;
            if outcome == RefreshOutcome::Published
                && let Some(feed) = writer.published()
            {
                readers.send_if_modified(|active| {
                    if active
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, feed.rules()))
                    {
                        return false;
                    }
                    *active = Some(Arc::clone(feed.rules()));
                    true
                });
            }
            Ok(FeedRefresh {
                outcome,
                fetch_error: downloaded.err(),
            })
        })
        .await
        .map_err(io::Error::other)?
    }
}

#[derive(Clone)]
pub struct FeedRules(watch::Receiver<Option<Arc<DomainZones>>>);

impl FeedRules {
    pub fn current(&self) -> Option<Arc<DomainZones>> {
        self.0.borrow().clone()
    }
}
