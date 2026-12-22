use std::io;

use tdns_config::forwarding::{ForwardingConfig, Protocol, UpstreamFile};

use super::RuleIndex;
use super::{
    AdGuardUpstreams, ForwardGroup, ForwardRule, ForwardTarget, ForwardTransport, ForwardingPolicy,
    GroupSelector,
};

#[derive(Debug, PartialEq, Eq)]
pub struct SkippedDomains {
    pub group: usize,
    pub rule: usize,
    pub positions: Vec<usize>,
}

impl ForwardingPolicy {
    /// Build a policy from a validated import. The caller supplies file handles
    /// and controls their lifetime, including retention across reloads.
    pub fn from_config(
        config: ForwardingConfig,
        mut open_upstream: impl FnMut(&UpstreamFile) -> io::Result<AdGuardUpstreams>,
    ) -> io::Result<(Self, Vec<SkippedDomains>)> {
        if config
            .networks
            .iter()
            .any(|(_, group)| group.is_some_and(|group| group >= config.groups.len()))
        {
            return Err(invalid("invalid forwarding group index"));
        }
        let mut skipped_domains = Vec::new();
        let mut groups = Vec::with_capacity(config.groups.len());
        for group in config.groups {
            let mut rules = Vec::with_capacity(group.rules.len());
            for rule in group.rules {
                let mut targets = Vec::new();
                for index in rule.forwarders {
                    let forwarder = config
                        .forwarders
                        .get(index)
                        .ok_or_else(|| invalid("invalid forwarder index"))?;
                    targets.extend(forwarder.addresses.iter().map(|endpoint| ForwardTarget {
                        transport: forwarder.protocol.into(),
                        endpoint: endpoint.clone(),
                        validate_dnssec: forwarder.validate_dnssec,
                    }));
                }
                let (rule, positions) = ForwardRule::from_legacy(rule.domains, targets)
                    .ok_or_else(|| invalid("invalid imported forwarding target"))?;
                if !positions.is_empty() {
                    skipped_domains.push(SkippedDomains {
                        group: groups.len(),
                        rule: rules.len(),
                        positions,
                    });
                }
                rules.push(rule);
            }
            groups.push(ForwardGroup {
                name: group.name,
                enabled: config.enabled && group.enabled,
                rules,
                upstream_files: group
                    .files
                    .iter()
                    .map(&mut open_upstream)
                    .collect::<io::Result<_>>()?,
            });
        }
        let clients = GroupSelector::new(Vec::new(), config.networks);
        let indexes = groups
            .iter()
            .map(|group| RuleIndex::new(&group.rules))
            .collect();
        Ok((
            Self {
                clients,
                groups,
                indexes,
            },
            skipped_domains,
        ))
    }
}

impl From<Protocol> for ForwardTransport {
    fn from(value: Protocol) -> Self {
        match value {
            Protocol::Udp => Self::Udp,
            Protocol::Tcp => Self::Tcp,
            Protocol::Tls => Self::Tls,
            Protocol::Https => Self::Https,
            Protocol::Quic => Self::Quic,
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
