//! Durable publication of one complete authority manifest at a time.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::{MAX_BYTES, Snapshot};

const ACTIVE: &str = "authority.json";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A dedicated local state directory. Keep source configuration outside it.
/// Only the writer touches the filesystem. Each query pins one complete generation.
pub struct Store {
    path: PathBuf,
    directory: File,
    writer: Mutex<Writer>,
    active: RwLock<Arc<Snapshot>>,
}

struct Writer {
    bytes: Vec<u8>,
    pending: Option<Arc<Snapshot>>,
}

impl Store {
    /// Recover only the last renamed manifest. A staged file is never authoritative.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(dir) {
            Ok(()) => {
                let parent = dir.parent().filter(|p| !p.as_os_str().is_empty());
                File::open(parent.unwrap_or(Path::new(".")))?.sync_all()?;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(io::Error::other("expected an authority state directory"));
        }
        let path = dir.canonicalize()?;
        let directory = File::open(&path)?;
        directory.try_lock()?;
        let manifest = path.join(ACTIVE);
        let mut bytes = Vec::new();
        let snapshot = match fs::symlink_metadata(&manifest) {
            Ok(info) if info.is_file() => {
                File::open(&manifest)?
                    .take(MAX_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)?;
                let candidate = Snapshot::parse(&bytes)?;
                // Finish any directory sync interrupted after a prior rename.
                directory.sync_all()?;
                candidate
            }
            Ok(_) => return Err(io::Error::other("expected a regular authority manifest")),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Snapshot::default(),
            Err(err) => return Err(err),
        };
        Ok(Self {
            path,
            directory,
            writer: Mutex::new(Writer {
                bytes,
                pending: None,
            }),
            active: RwLock::new(Arc::new(snapshot)),
        })
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.active.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Repeating the exact committed bytes is a no-op. A change requires a
    /// strictly newer generation, including after process restart.
    pub fn publish(&self, bytes: &[u8]) -> io::Result<()> {
        self.publish_with_sync(bytes, File::sync_all)
    }

    fn publish_with_sync(
        &self,
        bytes: &[u8],
        sync: impl Fn(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("authority writer failed"))?;
        self.complete(&mut writer, &sync)?;
        if !bytes.is_empty() && writer.bytes == bytes {
            return Ok(());
        }
        let candidate = Arc::new(Snapshot::parse(bytes)?);
        let previous = self.snapshot();
        if candidate.generation() <= previous.generation() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "authority generation must increase",
            ));
        }
        previous.validate_successor(&candidate)?;
        let owned = bytes.to_vec();
        self.replace(bytes)?;
        writer.bytes = owned;
        writer.pending = Some(candidate);
        self.complete(&mut writer, &sync)
    }

    // After rename, a failed directory sync leaves the disk commit uncertain.
    // Retry that acknowledgement before accepting any further generation.
    fn complete(
        &self,
        writer: &mut Writer,
        sync: &impl Fn(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(snapshot) = &writer.pending {
            sync(&self.directory)?;
            let previous = {
                let mut live = self.active.write().unwrap_or_else(|e| e.into_inner());
                std::mem::replace(&mut *live, Arc::clone(snapshot))
            };
            writer.pending = None;
            drop(previous);
        }
        Ok(())
    }

    fn replace(&self, bytes: &[u8]) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let (temporary, mut file) = loop {
            let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let name = format!(".authority-{}-{seq}.pending", std::process::id());
            let path = self.path.join(name);
            match options.open(&path) {
                Ok(file) => break (path, file),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        };
        let result = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, self.path.join(ACTIVE))
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &[u8] = br#"{"generation":1,"zones":[]}"#;
    const SECOND: &[u8] = br#"{"generation":2,"zones":[]}"#;

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            loop {
                let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
                let name = format!("tdns-authority-test-{}-{seq}", std::process::id());
                let path = std::env::temp_dir().join(name);
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("test directory: {err}"),
                }
            }
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn pinned_reader_and_restart_use_committed_generations() {
        let dir = Directory::new();
        let path = dir.0.join("state");
        let store = Store::open(&path).unwrap();
        assert_eq!(store.snapshot().generation(), 0);
        assert!(Store::open(&path).is_err());
        store.publish(FIRST).unwrap();
        let pinned = store.snapshot();
        store.publish(FIRST).unwrap();
        assert!(Arc::ptr_eq(&pinned, &store.snapshot()));
        assert!(store.publish(br#"{"generation":2,"zones":["#).is_err());
        assert!(store.publish(br#"{"generation":1, "zones":[]}"#).is_err());
        assert_eq!(fs::read(path.join(ACTIVE)).unwrap(), FIRST);
        store.publish(SECOND).unwrap();
        assert_eq!(pinned.generation(), 1);
        assert_eq!(store.snapshot().generation(), 2);
        drop(store);
        fs::write(path.join(".authority-0-0.pending"), FIRST).unwrap();
        let reopened = Store::open(&path).unwrap();
        assert_eq!(reopened.snapshot().generation(), 2);
        assert!(reopened.publish(FIRST).is_err());
        reopened.publish(SECOND).unwrap();
    }

    #[test]
    fn readers_see_the_previous_generation_until_directory_sync() {
        let dir = Directory::new();
        let store = Store::open(&dir.0).unwrap();
        store.publish(FIRST).unwrap();
        let failed = store.publish_with_sync(SECOND, |_| {
            assert_eq!(store.snapshot().generation(), 1);
            Err(io::Error::other("injected directory sync failure"))
        });
        assert!(failed.is_err());
        assert_eq!(store.snapshot().generation(), 1);
        store.publish(SECOND).unwrap();
        assert_eq!(store.snapshot().generation(), 2);
    }

    #[test]
    fn invalid_committed_state_is_never_treated_as_an_empty_store() {
        let dir = Directory::new();
        fs::write(dir.0.join(ACTIVE), b"{}").unwrap();
        assert!(Store::open(&dir.0).is_err());
    }
}
