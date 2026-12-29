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
    pub view: Option<String>,
    pub origin: String,
    pub before: Option<ZoneVersion>,
    pub after: Option<ZoneVersion>,
    pub rrsets: Vec<RrsetChange>,
}

impl ZoneChange {
    pub fn display_name(&self) -> String {
        self.view.as_ref().map_or_else(
            || self.origin.clone(),
            |view| format!("{view}/{}", self.origin),
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct RrsetChange {
    pub name: String,
    pub record_type: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
}

/// A view's routing selectors and whether its namespace serves locally.
#[derive(Debug, PartialEq, Eq)]
pub struct ViewConfiguration {
    /// Canonical client IP prefixes assigned to this namespace.
    pub clients: Vec<String>,
    /// Canonical destination IP prefixes assigned to this namespace.
    /// An empty list means all destination addresses.
    pub destinations: Vec<String>,
    /// Whether this namespace may answer locally served zones.
    pub locally_served_zones: bool,
}

/// The before and after routing configuration for one named authority view.
#[derive(Debug, PartialEq, Eq)]
pub struct ViewChange {
    /// Stable view name within the manifest.
    pub name: String,
    /// Configuration in the active snapshot, or `None` when newly added.
    pub before: Option<ViewConfiguration>,
    /// Configuration in the candidate snapshot, or `None` when removed.
    pub after: Option<ViewConfiguration>,
}

/// The originating live snapshot also distinguishes stores with equal generation numbers.
pub struct Preview {
    base: Arc<Snapshot>,
    bytes: Box<[u8]>,
    generation: u64,
    changes: Vec<ZoneChange>,
    views: Vec<ViewChange>,
    local: (bool, bool),
    exact_replay: bool,
}

impl Preview {
    pub fn view_changes(&self) -> &[ViewChange] {
        &self.views
    }

    fn compare_views(base: &Snapshot, candidate: &Snapshot) -> Vec<ViewChange> {
        let names: std::collections::BTreeSet<_> =
            base.view_names().chain(candidate.view_names()).collect();
        names
            .into_iter()
            .filter_map(|name| {
                let before = base.view_configuration(name);
                let after = candidate.view_configuration(name);
                (before != after).then(|| ViewChange {
                    name: name.into(),
                    before,
                    after,
                })
            })
            .collect()
    }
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
        let views = Preview::compare_views(&base, &candidate);
        Ok(Preview {
            base,
            bytes: bytes.into(),
            generation: candidate.generation(),
            changes,
            views,
            local,
            exact_replay,
        })
    }

    /// The validation callback runs under the publication writer lock, after
    /// completing any pending directory sync and before staging a replacement.
    /// Reject previews from another store or a replaced live snapshot.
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
