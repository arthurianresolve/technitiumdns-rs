//! Standalone test helper for the vendored Hickory crate.

/// Hickory's upstream test helper initializes tracing. The vendored tests do
/// not require a subscriber to make assertions, so this is deliberately empty.
pub fn subscribe() {}
