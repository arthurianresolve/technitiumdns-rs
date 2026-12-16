//! Advanced Forwarding selects an internal route without modifying a DNS question.

use std::{fmt, net::IpAddr};

use ipnet::IpNet;

use crate::{selector::GroupSelector, valid_domain};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardTransport {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    Https3,
}

#[derive(Eq, PartialEq)]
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
    domains: Vec<String>,
    targets: Vec<ForwardTarget>,
}

impl ForwardRule {
    pub fn new(domains: Vec<String>, targets: Vec<ForwardTarget>) -> Option<Self> {
        if domains.iter().any(|name| !valid_domain(name))
            || targets.iter().any(|target| target.endpoint.is_empty())
        {
            return None;
        }
        Some(Self { domains, targets })
    }

    fn matched_domain(&self, labels: &[&[u8]]) -> Option<&str> {
        self.domains
            .iter()
            .filter_map(|rule| match_domain(rule, labels).map(|rank| (rank, rule.as_str())))
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, rule)| rule)
    }
}

pub struct ForwardGroup {
    pub name: String,
    pub enabled: bool,
    pub rules: Vec<ForwardRule>,
}

pub struct ForwardingPolicy {
    clients: GroupSelector<usize>,
    groups: Vec<ForwardGroup>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardRoute<'a> {
    /// Internal view identity used by the resolver. It never becomes public ECS.
    pub network: IpNet,
    pub group: &'a str,
    pub rule: &'a str,
    pub targets: &'a [ForwardTarget],
}

impl ForwardingPolicy {
    pub fn new(networks: Vec<(IpNet, usize)>, groups: Vec<ForwardGroup>) -> Option<Self> {
        if networks.iter().any(|(_, group)| *group >= groups.len()) {
            return None;
        }
        Some(Self {
            clients: GroupSelector::new(Vec::new(), networks),
            groups,
        })
    }

    /// Select a route for an admitted recursive question. Consult authority only for the catch-all.
    pub fn select(
        &self,
        client: IpAddr,
        labels: &[&[u8]],
        locally_served: impl FnOnce() -> bool,
    ) -> Option<ForwardRoute<'_>> {
        let (network, index) = self.clients.select_network(client)?;
        let group = &self.groups[*index];
        if !group.enabled {
            return None;
        }
        let mut best: Option<(&str, &[ForwardTarget])> = None;
        for rule in &group.rules {
            let Some(domain) = rule.matched_domain(labels) else {
                continue;
            };
            if best.is_none_or(|(previous, _)| {
                domain.len() > previous.len()
                    || (domain.len() == previous.len() && is_wildcard(previous))
            }) {
                best = Some((domain, &rule.targets));
            }
        }
        let (rule, targets) = best?;
        if targets.is_empty() || (rule == "*" && locally_served()) {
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

/// The catch-all and a wildcard yield to an equally long exact name.
fn is_wildcard(rule: &str) -> bool {
    rule == "*" || rule.starts_with("*.")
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
