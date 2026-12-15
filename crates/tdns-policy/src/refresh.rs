//! One independently published feed and its replaceable recovery file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

use crate::{Action, DomainFeed, DomainZones, FeedError, FeedFormat};

const MAGIC: &[u8; 8] = b"TDNSBL1\0";
const NO_LAST_MODIFIED: u64 = u64::MAX;
static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub enum Fetch<'a> {
    Failed,
    NotModified,
    Downloaded {
        bytes: &'a [u8],
        last_modified: Option<SystemTime>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefreshOutcome {
    Published,
    Unchanged,
    NotModified,
    MissingCachedFeed,
    FetchFailed,
    Rejected(FeedError),
    NoUsableRules,
}

/// The feed's accepted representation. Readers can hold the immutable rules while it updates.
pub struct PublishedFeed {
    rules: Arc<DomainZones>,
    digest: [u8; 32],
    last_modified: Option<SystemTime>,
    accepted_at: SystemTime,
}

impl PublishedFeed {
    pub fn rules(&self) -> &Arc<DomainZones> {
        &self.rules
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn last_modified(&self) -> Option<SystemTime> {
        self.last_modified
    }

    /// The persisted acceptance time, at whole-second precision.
    pub fn accepted_at(&self) -> SystemTime {
        self.accepted_at
    }
}

/// The serialized writer for one configured feed with its own cache path.
pub struct FeedCache {
    path: PathBuf,
    format: FeedFormat,
    byte_limit: usize,
    published: Option<PublishedFeed>,
    last_checked: Option<SystemTime>,
}

impl FeedCache {
    /// A missing file starts with no published rules. A corrupt file is reported to the caller.
    pub fn open(path: PathBuf, format: FeedFormat, byte_limit: usize) -> io::Result<Self> {
        let published = match File::open(&path) {
            Ok(file) => Some(restore(file, format, byte_limit)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok(Self {
            path,
            format,
            byte_limit,
            published,
            last_checked: None,
        })
    }

    pub fn published(&self) -> Option<&PublishedFeed> {
        self.published.as_ref()
    }

    /// The last completed fetch attempt observed by this writer since opening the cache.
    pub fn last_checked(&self) -> Option<SystemTime> {
        self.last_checked
    }

    pub fn byte_limit(&self) -> usize {
        self.byte_limit
    }

    /// Publish a usable representation after its file is replaced and synchronized.
    pub fn refresh(
        &mut self,
        fetch: Fetch<'_>,
        checked_at: SystemTime,
    ) -> io::Result<RefreshOutcome> {
        self.last_checked = Some(checked_at);
        let (bytes, last_modified) = match fetch {
            Fetch::Failed => return Ok(RefreshOutcome::FetchFailed),
            Fetch::NotModified => {
                return Ok(if self.published.is_some() {
                    RefreshOutcome::NotModified
                } else {
                    RefreshOutcome::MissingCachedFeed
                });
            }
            Fetch::Downloaded {
                bytes,
                last_modified,
            } => (bytes, last_modified),
        };
        if bytes.len() > self.byte_limit {
            return Ok(RefreshOutcome::Rejected(FeedError::TooLarge));
        }
        let digest = Sha256::digest(bytes).into();
        let modified_seconds = last_modified.map(unix_seconds).transpose()?;
        let last_modified = modified_seconds.map(utc_time).transpose()?;
        let rules = match &self.published {
            Some(active) if active.digest == digest => {
                if active.last_modified == last_modified {
                    return Ok(RefreshOutcome::Unchanged);
                }
                Arc::clone(&active.rules)
            }
            _ => match DomainFeed::parse(bytes, self.format, self.byte_limit) {
                Ok(feed) if has_rules(&feed) => Arc::new(feed.into_zones()),
                Ok(_) => return Ok(RefreshOutcome::NoUsableRules),
                Err(error) => return Ok(RefreshOutcome::Rejected(error)),
            },
        };
        let accepted_seconds = unix_seconds(checked_at)?;
        let accepted_at = utc_time(accepted_seconds)?;
        persist(
            &self.path,
            self.format,
            accepted_seconds,
            modified_seconds,
            digest,
            bytes,
        )?;
        self.published = Some(PublishedFeed {
            rules,
            digest,
            last_modified,
            accepted_at,
        });
        Ok(RefreshOutcome::Published)
    }
}

fn has_rules(feed: &DomainFeed) -> bool {
    !feed.allowed().is_empty() || !feed.blocked().is_empty()
}

fn utc_time(seconds: u64) -> io::Result<SystemTime> {
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or_else(|| invalid("feed timestamp is out of range"))
}

fn unix_seconds(time: SystemTime) -> io::Result<u64> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn format_byte(format: FeedFormat) -> u8 {
    match format {
        FeedFormat::Core(Action::Allow) => 0,
        FeedFormat::Core(Action::Block) => 1,
        FeedFormat::AdvancedHosts(Action::Allow) => 2,
        FeedFormat::AdvancedHosts(Action::Block) => 3,
        FeedFormat::AdvancedAdblock => 4,
    }
}

fn restore(mut file: File, format: FeedFormat, byte_limit: usize) -> io::Result<PublishedFeed> {
    let mut prefix = [0; 9];
    file.read_exact(&mut prefix)?;
    if &prefix[..8] != MAGIC || prefix[8] != format_byte(format) {
        return Err(invalid("feed cache version or format differs"));
    }
    let accepted_at = utc_time(u64::from_le_bytes(read_array(&mut file)?))?;
    let modified = u64::from_le_bytes(read_array(&mut file)?);
    let last_modified = if modified == NO_LAST_MODIFIED {
        None
    } else {
        Some(utc_time(modified)?)
    };
    let digest = read_array(&mut file)?;
    let mut bytes = Vec::new();
    file.take((byte_limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > byte_limit || digest != <[u8; 32]>::from(Sha256::digest(&bytes)) {
        return Err(invalid(
            "feed cache content differs from its accepted representation",
        ));
    }
    let feed = DomainFeed::parse(&bytes, format, byte_limit)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if !has_rules(&feed) {
        return Err(invalid("feed cache contains no usable rules"));
    }
    Ok(PublishedFeed {
        rules: Arc::new(feed.into_zones()),
        digest,
        last_modified,
        accepted_at,
    })
}

fn read_array<const N: usize>(file: &mut File) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn persist(
    path: &Path,
    format: FeedFormat,
    accepted: u64,
    modified: Option<u64>,
    digest: [u8; 32],
    bytes: &[u8],
) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let directory = File::open(parent)?;
    let (staging, mut file) = staged_file(parent)?;
    let result = (|| {
        file.write_all(MAGIC)?;
        file.write_all(&[format_byte(format)])?;
        file.write_all(&accepted.to_le_bytes())?;
        file.write_all(&modified.unwrap_or(NO_LAST_MODIFIED).to_le_bytes())?;
        file.write_all(&digest)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&staging, path)?;
        directory.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(staging);
    }
    result
}

fn staged_file(parent: &Path) -> io::Result<(PathBuf, File)> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    loop {
        let sequence = STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".feed-{}-{sequence}.pending", std::process::id()));
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
}
