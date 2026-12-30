//! Advanced Forwarding selects an internal route without modifying a DNS question.

use std::{fmt, net::IpAddr, sync::Arc};

use ipnet::IpNet;

use crate::{selector::GroupSelector, valid_domain};

mod adguard;
mod config;
mod index;

use index::RuleIndex;

pub use adguard::AdGuardUpstreams;
pub use config::SkippedDomains;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ForwardTransport {
    DnsCrypt,
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    Https3,
}

#[derive(Eq, Hash, PartialEq)]
pub struct ForwardTarget {
    pub transport: ForwardTransport,
    pub endpoint: String,
    pub validate_dnssec: bool,
}

impl fmt::Debug for ForwardTarget {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("ForwardTarget")
            .field("transport", &self.transport)
            .field("validate_dnssec", &self.validate_dnssec)
            .finish_non_exhaustive()
    }
}

pub struct ForwardRule {
    domains: Vec<Arc<str>>,
    targets: Arc<[ForwardTarget]>,
}

impl ForwardRule {
    pub fn new(domains: Vec<String>, targets: Vec<ForwardTarget>) -> Option<Self> {
        if domains.iter().any(|name| !valid_domain(name))
            || targets.iter().any(|target| target.endpoint.is_empty())
        {
            return None;
        }
        Some(Self {
            domains: domains.into_iter().map(Arc::from).collect(),
            targets: targets.into(),
        })
    }

    /// Import legacy rule; return zero-based skipped-domain indexes.
    /// Preserve supported spelling/order. No supported domains: inert rule.
    /// Empty endpoint strings fail; endpoint syntax unchecked here.
    pub fn from_legacy(
        mut domains: Vec<String>,
        targets: Vec<ForwardTarget>,
    ) -> Option<(Self, Vec<usize>)> {
        let mut skipped = Vec::new();
        let mut index = 0;
        domains.retain(|name| {
            let supported = valid_domain(name);
            if !supported {
                skipped.push(index);
            }
            index += 1;
            supported
        });
        Self::new(domains, targets).map(|rule| (rule, skipped))
    }

    fn matched_domain(&self, labels: &[&[u8]]) -> Option<&Arc<str>> {
        self.domains
            .iter()
            .filter_map(|rule| match_domain(rule, labels).map(|rank| (rank, rule)))
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, rule)| rule)
    }
}

pub struct ForwardGroup {
    pub name: String,
    pub enabled: bool,
    pub rules: Vec<ForwardRule>,
    pub upstream_files: Vec<AdGuardUpstreams>,
}

pub struct ForwardingPolicy {
    clients: GroupSelector<Option<usize>>,
    groups: Vec<ForwardGroup>,
    indexes: Vec<RuleIndex>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardRoute<'a> {
    /// Internal view identity used by the resolver. It never becomes public ECS.
    pub network: IpNet,
    pub group: &'a str,
    pub rule: Arc<str>,
    pub targets: Arc<[ForwardTarget]>,
}

impl ForwardingPolicy {
    pub fn new(networks: Vec<(IpNet, usize)>, groups: Vec<ForwardGroup>) -> Option<Self> {
        if networks.iter().any(|(_, group)| *group >= groups.len()) {
            return None;
        }
        Some(Self {
            clients: GroupSelector::new(
                Vec::new(),
                networks
                    .into_iter()
                    .map(|(network, group)| (network, Some(group)))
                    .collect(),
            ),
            indexes: groups
                .iter()
                .map(|group| RuleIndex::new(&group.rules))
                .collect(),
            groups,
        })
    }

    /// Longest client prefix selects group; disabled/missing group stops fallback.
    /// Consult authority only for the selected, nonempty catch-all.
    pub fn select(
        &self,
        client: IpAddr,
        labels: &[&[u8]],
        locally_served: impl FnOnce() -> bool,
    ) -> Option<ForwardRoute<'_>> {
        let (network, index) = self.clients.select_network(client)?;
        let index = (*index)?;
        let group = &self.groups[index];
        if !group.enabled {
            return None;
        }
        let (rule, targets) = self.indexes[index]
            .select(&group.rules, labels)
            .map(|(rule, targets)| (Arc::clone(rule), Arc::clone(targets)))
            .or_else(|| {
                if group.upstream_files.is_empty() {
                    return None;
                }
                let host = upstream_host(labels);
                group
                    .upstream_files
                    .iter()
                    .find_map(|file| file.select(labels, host.as_deref()))
            })?;
        if targets.is_empty() || (rule.as_ref() == "*" && locally_served()) {
            return None;
        }
        Some(ForwardRoute {
            network,
            group: &group.name,
            rule,
            targets,
        })
    }
}

type MatchedRoute = (Arc<str>, Arc<[ForwardTarget]>);

fn select_rule<'a>(
    rules: impl Iterator<Item = (&'a ForwardRule, &'a Arc<[ForwardTarget]>)>,
    labels: &[&[u8]],
) -> Option<(&'a Arc<str>, &'a Arc<[ForwardTarget]>)> {
    let mut best: Option<(&Arc<str>, &Arc<[ForwardTarget]>)> = None;
    for (rule, targets) in rules {
        let Some(domain) = rule.matched_domain(labels) else {
            continue;
        };
        if best.is_none_or(|(previous, _)| {
            // Only a wildcard suffix yields on a tie. The bare catch-all keeps its place.
            domain.len() > previous.len()
                || (domain.len() == previous.len() && previous.starts_with("*."))
        }) {
            best = Some((domain, targets));
        }
    }
    best
}

fn upstream_host(labels: &[&[u8]]) -> Option<String> {
    let mut host = String::new();
    for label in labels {
        if label.is_empty() || label.contains(&b'.') {
            return None;
        }
        if !host.is_empty() {
            host.push('.');
        }
        host.push_str(str::from_utf8(label).ok()?);
    }
    host.make_ascii_lowercase();
    Some(host)
}

// Within one rule entry, the reference walks from the full name toward its
// parents, checking a literal name before its wildcard at each level.
fn match_domain(rule: &str, labels: &[&[u8]]) -> Option<(usize, bool)> {
    if rule == "*" {
        return Some((0, false));
    }
    if rule.is_empty() {
        return labels.is_empty().then_some((0, true));
    }
    let wildcard = rule.strip_prefix("*.");
    let mut remaining = labels.iter().rev();
    let mut depth = 0;
    for expected in wildcard.unwrap_or(rule).rsplit('.') {
        let actual = remaining.next()?;
        if !actual
            .iter()
            .map(u8::to_ascii_lowercase)
            .eq(expected.bytes())
        {
            return None;
        }
        depth += 1;
    }
    match wildcard {
        Some(_) => remaining.next().map(|_| (depth + 1, false)),
        None => Some((depth, true)),
    }
}
