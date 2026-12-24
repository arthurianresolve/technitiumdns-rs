//! Feed refresh and publication across the transport and policy boundaries.

use std::fmt;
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
    pub status: FeedStatus,
}

/// A feed's latest fetch attempt and confirmed publication are separate events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeedStatus {
    pub last_fetch_attempt: Option<SystemTime>,
    pub last_successful_publication: Option<SystemTime>,
    pub active_digest: Option<[u8; 32]>,
    pub publication_pending_sync: bool,
}

impl FeedStatus {
    fn from_cache(cache: &FeedCache) -> Self {
        Self {
            last_fetch_attempt: cache.last_checked(),
            last_successful_publication: cache
                .confirmed_publication()
                .map(|feed| feed.accepted_at()),
            active_digest: cache.published().map(|feed| feed.digest()),
            publication_pending_sync: cache.publication_pending_sync(),
        }
    }
}

impl fmt::Display for FeedStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "last_fetch_attempt={:?} last_successful_publication={:?} publication_pending_sync={} active_digest=",
            self.last_fetch_attempt,
            self.last_successful_publication,
            self.publication_pending_sync
        )?;
        if let Some(digest) = self.active_digest {
            for byte in digest {
                write!(formatter, "{byte:02x}")?;
            }
        } else {
            formatter.write_str("none")?;
        }
        Ok(())
    }
}

/// Coordinates one configured feed. Each feed has its own sequential writer.
pub struct ManagedFeed {
    path: PathBuf,
    writer: Arc<Mutex<FeedState>>,
    refresh_gate: Mutex<()>,
    readers: watch::Sender<Option<Arc<DomainZones>>>,
    rejected_cache: Option<io::Error>,
}

struct FeedState {
    source: Arc<FeedUrl>,
    format: FeedFormat,
    cache: FeedCache,
    generation: u64,
    enabled: bool,
}

pub struct FeedReconfiguration {
    pub generation: u64,
    pub rejected_cache: Option<io::Error>,
}

impl ManagedFeed {
    pub fn open(
        source: FeedUrl,
        path: PathBuf,
        format: FeedFormat,
        byte_limit: usize,
    ) -> io::Result<Self> {
        let (cache, rejected_cache) =
            FeedCache::open_for_source(path.clone(), format, byte_limit, source.digest())?;
        let (readers, _) = watch::channel(cache.published().map(|feed| Arc::clone(feed.rules())));
        Ok(Self {
            path,
            writer: Arc::new(Mutex::new(FeedState {
                source: Arc::new(source),
                format,
                cache,
                generation: 1,
                enabled: true,
            })),
            refresh_gate: Mutex::new(()),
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
            .cache
            .published()
            .map(|feed| feed.accepted_at())
    }

    pub async fn status(&self) -> FeedStatus {
        let writer = self.writer.lock().await;
        FeedStatus::from_cache(&writer.cache)
    }

    /// Replace the source/parser or enable state without waiting for HTTP.
    /// A response for an older generation cannot update the cache or readers.
    /// Group assignments belong to the policy snapshot, not to the download.
    pub async fn reconfigure(
        &self,
        source: FeedUrl,
        format: FeedFormat,
        enabled: bool,
    ) -> io::Result<FeedReconfiguration> {
        let mut writer = Arc::clone(&self.writer).lock_owned().await;
        let same_source = writer.source.digest() == source.digest() && writer.format == format;
        if same_source && writer.enabled == enabled {
            return Ok(FeedReconfiguration {
                generation: writer.generation,
                rejected_cache: None,
            });
        }
        let generation = writer
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("feed configuration generation exhausted"))?;
        let path = self.path.clone();
        let readers = self.readers.clone();
        tokio::task::spawn_blocking(move || {
            let rejected_cache = if same_source {
                None
            } else {
                let (cache, rejected) = FeedCache::open_for_source(
                    path,
                    format,
                    writer.cache.byte_limit(),
                    source.digest(),
                )?;
                writer.cache = cache;
                writer.source = Arc::new(source);
                writer.format = format;
                rejected
            };
            writer.enabled = enabled;
            writer.generation = generation;
            readers.send_replace(
                enabled
                    .then(|| {
                        writer
                            .cache
                            .published()
                            .map(|feed| Arc::clone(feed.rules()))
                    })
                    .flatten(),
            );
            Ok(FeedReconfiguration {
                generation,
                rejected_cache,
            })
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Readers can clone the current immutable rules without waiting for HTTP or disk work.
    pub fn subscribe(&self) -> FeedRules {
        FeedRules(self.readers.subscribe())
    }

    pub async fn refresh(&self, downloader: &FeedDownloader) -> io::Result<FeedRefresh> {
        let _refresh = self.refresh_gate.lock().await;
        let (source, generation, validator, byte_limit) = {
            let writer = self.writer.lock().await;
            if !writer.enabled {
                return Ok(FeedRefresh {
                    outcome: RefreshOutcome::Disabled,
                    fetch_error: None,
                    status: FeedStatus::from_cache(&writer.cache),
                });
            }
            (
                Arc::clone(&writer.source),
                writer.generation,
                writer
                    .cache
                    .published()
                    .and_then(|feed| feed.last_modified()),
                writer.cache.byte_limit(),
            )
        };
        let downloaded = downloader.fetch(&source, validator, byte_limit).await;
        let checked_at = SystemTime::now();
        let mut writer = Arc::clone(&self.writer).lock_owned().await;
        if writer.generation != generation {
            return Ok(FeedRefresh {
                outcome: RefreshOutcome::Superseded,
                fetch_error: downloaded.err(),
                status: FeedStatus::from_cache(&writer.cache),
            });
        }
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
            let outcome = writer.cache.refresh(fetch, checked_at);
            let outcome = share_refresh_result(
                &readers,
                writer.cache.published().map(|feed| feed.rules()),
                outcome,
            )?;
            Ok(FeedRefresh {
                outcome,
                fetch_error: downloaded.err(),
                status: FeedStatus::from_cache(&writer.cache),
            })
        })
        .await
        .map_err(io::Error::other)?
    }
}

fn share_refresh_result(
    readers: &watch::Sender<Option<Arc<DomainZones>>>,
    latest: Option<&Arc<DomainZones>>,
    outcome: io::Result<RefreshOutcome>,
) -> io::Result<RefreshOutcome> {
    // A directory sync can fail after a new cache file has become visible.
    if (outcome.is_err() || matches!(outcome, Ok(RefreshOutcome::Published)))
        && let Some(latest) = latest
    {
        readers.send_if_modified(|active| {
            if active
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, latest))
            {
                return false;
            }
            *active = Some(Arc::clone(latest));
            true
        });
    }
    outcome
}

#[derive(Clone)]
pub struct FeedRules(watch::Receiver<Option<Arc<DomainZones>>>);

impl FeedRules {
    pub fn current(&self) -> Option<Arc<DomainZones>> {
        self.0.borrow().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_error_shares_changed_rules_without_republishing_the_same_snapshot() {
        let previous =
            Arc::new(DomainZones::configured(Vec::new(), vec!["previous.example".into()]).unwrap());
        let latest =
            Arc::new(DomainZones::configured(Vec::new(), vec!["new.example".into()]).unwrap());
        let (sender, mut reader) = watch::channel(Some(Arc::clone(&previous)));
        let failure = || Err(io::Error::other("synthetic directory sync failure"));

        assert_eq!(
            share_refresh_result(&sender, Some(&previous), failure())
                .unwrap_err()
                .to_string(),
            "synthetic directory sync failure"
        );
        assert!(!reader.has_changed().unwrap());
        assert!(share_refresh_result(&sender, Some(&latest), failure()).is_err());
        assert!(reader.has_changed().unwrap());
        assert!(Arc::ptr_eq(
            reader.borrow_and_update().as_ref().unwrap(),
            &latest
        ));

        assert!(share_refresh_result(&sender, Some(&latest), failure()).is_err());
        assert!(!reader.has_changed().unwrap());
    }
}
