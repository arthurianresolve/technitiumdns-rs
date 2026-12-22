//! S06-PUBLISH-001. A preview owns exactly the bytes it describes.
use crate::{Snapshot, Store};
use std::io;
use std::sync::Arc;

#[derive(Debug, PartialEq, Eq)]
pub struct ZoneVersion {
    pub serial: u32,
    pub catalogue: Option<String>,
    pub source: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ZoneChange {
    pub origin: String,
    pub before: Option<ZoneVersion>,
    pub after: Option<ZoneVersion>,
    pub rrsets: Vec<RrsetChange>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RrsetChange {
    pub name: String,
    pub record_type: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
}

/// The originating live snapshot also distinguishes stores with equal generation numbers.
pub struct Preview {
    base: Arc<Snapshot>,
    bytes: Box<[u8]>,
    generation: u64,
    changes: Vec<ZoneChange>,
    local: (bool, bool),
    exact_replay: bool,
}

impl Preview {
    pub fn generations(&self) -> (u64, u64) {
        (self.base.generation(), self.generation)
    }

    pub fn changes(&self) -> &[ZoneChange] {
        &self.changes
    }

    pub fn locally_served_zones(&self) -> (bool, bool) {
        self.local
    }

    pub fn is_exact_replay(&self) -> bool {
        self.exact_replay
    }
}

impl Store {
    /// Parsing is read-only. Ownership and serial conflicts are visible for review
    /// but remain subject to normal successor checks at commit time.
    pub fn preview(&self, bytes: &[u8]) -> io::Result<Preview> {
        let (base, exact_replay) = self.preview_base(bytes)?;
        let candidate = Snapshot::parse(bytes)?;
        let (changes, local) = base.diff(&candidate);
        Ok(Preview {
            base,
            bytes: bytes.into(),
            generation: candidate.generation(),
            changes,
            local,
            exact_replay,
        })
    }

    /// The validation callback runs under the publication writer lock, after
    /// completing any pending directory sync and before staging a replacement.
    pub fn publish_preview(
        &self,
        preview: Preview,
        check: impl Fn() -> io::Result<()>,
        validate: impl Fn(&Snapshot) -> io::Result<()>,
    ) -> io::Result<()> {
        self.publish_validated(&preview.bytes, check, |candidate| {
            if !Arc::ptr_eq(&preview.base, &self.snapshot()) {
                return Err(io::Error::other("stale authority preview"));
            }
            validate(candidate)
        })
    }
}
