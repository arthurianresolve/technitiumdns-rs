//! Read-only probes for pinned binary migration formats.

mod envelope;
pub mod zone;

pub use envelope::{ZoneEnvelope, ZoneEnvelopeError, inspect_zone};
