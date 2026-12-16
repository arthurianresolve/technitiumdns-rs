//! ECS scope selection within one query tuple and one policy view.
//!
//! The caller owns tuple/view partitioning and cache admission. This selector
//! applies the RFC 7871 §7.3.2 longest-prefix rule to eligible live entries.

use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeUse {
    /// Valid for every client address covered by the response scope.
    Covering,
    /// RFC 7871 §7.3.1 special entry, usable only after no covering match.
    ExactSource(u8),
}

/// Public ECS scope provenance from an upstream reply or a cached copy of it.
/// Private forwarding view markers do not belong in this type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpstreamEcsScope {
    /// The upstream response had no ECS option, equivalent to scope zero.
    Absent,
    /// The scope explicitly reported by an upstream ECS option.
    Reported(u8),
}

/// Shape the ECS scope sent to a client from public upstream provenance.
/// The caller validates the client's ECS fields and any upstream scope against
/// their address family before invoking this backend-neutral rule.
pub fn public_response_scope(
    client_source_prefix: Option<u8>,
    upstream: UpstreamEcsScope,
) -> Option<u8> {
    client_source_prefix.map(|_| match upstream {
        UpstreamEcsScope::Absent => 0,
        UpstreamEcsScope::Reported(scope) => scope,
    })
}

#[derive(Clone, Debug)]
pub struct ScopedEntry<T> {
    pub network: IpNet,
    pub use_as: ScopeUse,
    pub expires_at: u64,
    pub value: T,
}

/// Select an unexpired RRset for `client` from entries already isolated by
/// name, type, class and policy view. `source_prefix` is the client's ECS
/// SOURCE PREFIX-LENGTH, or `None` when the client sent no ECS option.
pub fn select_scope<T>(
    entries: &[ScopedEntry<T>],
    client: IpAddr,
    source_prefix: Option<u8>,
    now: u64,
) -> Option<&ScopedEntry<T>> {
    let matching =
        |entry: &&ScopedEntry<T>| now < entry.expires_at && entry.network.contains(&client);
    entries
        .iter()
        .filter(|entry| entry.use_as == ScopeUse::Covering && matching(entry))
        .max_by_key(|entry| entry.network.prefix_len())
        .or_else(|| {
            let source = source_prefix?;
            entries
                .iter()
                .filter(|entry| entry.use_as == ScopeUse::ExactSource(source) && matching(entry))
                .max_by_key(|entry| entry.network.prefix_len())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        network: &str,
        use_as: ScopeUse,
        expires_at: u64,
        value: &'static str,
    ) -> ScopedEntry<&'static str> {
        ScopedEntry {
            network: network.parse().unwrap(),
            use_as,
            expires_at,
            value,
        }
    }

    #[test]
    fn overlapping_ipv4_scopes_choose_longest_in_both_orders() {
        let broad = entry("198.51.0.0/16", ScopeUse::Covering, 120, "broad");
        let narrow = entry("198.51.100.0/24", ScopeUse::Covering, 120, "narrow");
        let client = "198.51.100.8".parse().unwrap();
        for entries in [
            [broad.clone(), narrow.clone()],
            [narrow.clone(), broad.clone()],
        ] {
            assert_eq!(
                select_scope(&entries, client, Some(24), 0).unwrap().value,
                "narrow"
            );
            assert_eq!(
                select_scope(&entries, client, None, 0).unwrap().value,
                "narrow"
            );
        }
        let outside = "198.51.101.8".parse().unwrap();
        assert_eq!(
            select_scope(&[broad, narrow], outside, Some(24), 0)
                .unwrap()
                .value,
            "broad"
        );
    }

    #[test]
    fn expired_narrow_scope_does_not_hide_live_broad_scope() {
        let entries = [
            entry("198.51.100.0/24", ScopeUse::Covering, 10, "narrow"),
            entry("198.51.0.0/16", ScopeUse::Covering, 120, "broad"),
        ];
        let client = "198.51.100.8".parse().unwrap();
        assert_eq!(
            select_scope(&entries, client, Some(24), 9).unwrap().value,
            "narrow"
        );
        assert_eq!(
            select_scope(&entries, client, Some(24), 10).unwrap().value,
            "broad"
        );
        assert!(select_scope(&entries, client, Some(24), 120).is_none());
    }

    #[test]
    fn special_source_entries_are_only_a_fallback_for_the_matching_source_length() {
        let special = entry("198.51.100.0/24", ScopeUse::ExactSource(24), 120, "special");
        let broad = entry("198.51.0.0/16", ScopeUse::Covering, 120, "broad");
        let client = "198.51.100.8".parse().unwrap();
        assert_eq!(
            select_scope(&[special.clone(), broad], client, Some(24), 0)
                .unwrap()
                .value,
            "broad"
        );
        assert_eq!(
            select_scope(std::slice::from_ref(&special), client, Some(24), 0)
                .unwrap()
                .value,
            "special"
        );
        assert!(select_scope(std::slice::from_ref(&special), client, Some(16), 0).is_none());
        assert!(select_scope(&[special], client, None, 0).is_none());
    }

    #[test]
    fn ipv6_scopes_are_family_specific() {
        let entries = [
            entry("2001:db8:1::/48", ScopeUse::Covering, 120, "broad"),
            entry("2001:db8:1:100::/56", ScopeUse::Covering, 120, "narrow"),
        ];
        assert_eq!(
            select_scope(&entries, "2001:db8:1:123::8".parse().unwrap(), Some(56), 0)
                .unwrap()
                .value,
            "narrow"
        );
        assert!(select_scope(&entries, "198.51.100.8".parse().unwrap(), Some(24), 0).is_none());
    }

    #[test]
    fn public_scope_uses_only_upstream_ecs_provenance() {
        assert_eq!(
            public_response_scope(Some(24), UpstreamEcsScope::Absent),
            Some(0)
        );
        assert_eq!(
            public_response_scope(Some(0), UpstreamEcsScope::Absent),
            Some(0)
        );
        assert_eq!(public_response_scope(None, UpstreamEcsScope::Absent), None);
        assert_eq!(
            public_response_scope(Some(24), UpstreamEcsScope::Reported(16)),
            Some(16)
        );
        assert_eq!(
            public_response_scope(Some(24), UpstreamEcsScope::Reported(32)),
            Some(32)
        );
    }
}
