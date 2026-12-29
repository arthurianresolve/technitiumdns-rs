//! MI-028 trial overlay for the explicit forwarder's per-key scope vector.
//!
//! The sorted vector is the index. It keeps one copy of each entry and uses
//! the production cache's namespace, expiry, retry and eviction machinery.
//! Moving elements during admission and expiry is part of the measured cost.

use std::net::IpAddr;

use crate::ecs_cache::{ScopeUse, ScopedEntry};
use ipnet::IpNet;

type SearchKey = (u8, IpNet, Option<u8>);

fn key<T>(entry: &ScopedEntry<T>) -> SearchKey {
    let source = match entry.use_as {
        ScopeUse::Covering => None,
        ScopeUse::ExactSource(source) => Some(source),
    };
    (entry.network.prefix_len(), entry.network, source)
}

/// The cache removes a previous entry with the same network and use first.
pub(super) fn insert_scope<T>(entries: &mut Vec<ScopedEntry<T>>, entry: ScopedEntry<T>) {
    let index = entries.binary_search_by_key(&key(&entry), key).unwrap_err();
    entries.insert(index, entry);
}

pub(super) fn select_scope<T>(
    entries: &[ScopedEntry<T>],
    client: IpAddr,
    source: Option<u8>,
    now: u64,
) -> Option<&ScopedEntry<T>> {
    select_scope_by(entries, client, source, |entry| now < entry.expires_at)
}

/// Search only retained prefix lengths, most specific first. A covering
/// answer always outranks an exact-source fallback, even at a shorter prefix.
pub(super) fn select_scope_by<T>(
    entries: &[ScopedEntry<T>],
    client: IpAddr,
    source: Option<u8>,
    eligible: impl Fn(&ScopedEntry<T>) -> bool,
) -> Option<&ScopedEntry<T>> {
    let mut remaining = entries;
    let mut fallback = None;
    while let Some(last) = remaining.last() {
        let width = last.network.prefix_len();
        if let Ok(network) = IpNet::new(client, width) {
            let network = network.trunc();
            let find = |usage| {
                let index = remaining
                    .binary_search_by_key(&(width, network, usage), key)
                    .ok()?;
                let entry = &remaining[index];
                eligible(entry).then_some(entry)
            };
            if let Some(hit) = find(None) {
                return Some(hit);
            }
            // classify_stored_scope always stores ExactSource(n) at /n.
            if source == Some(width) {
                fallback = find(source);
            }
        }
        let end = remaining.partition_point(|entry| entry.network.prefix_len() < width);
        remaining = &remaining[..end];
    }
    fallback
}
