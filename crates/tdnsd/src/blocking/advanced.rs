use std::io;

use tdns_config::blocking::{
    AdvancedBlocking, AdvancedFeedFormat, BlockingResponse, GroupFeed, ListenerEndpoint,
};
use tdns_engine::blocking::{AdvancedFeed, AdvancedFeedKind, AdvancedGroup, AdvancedPolicy};
use tdns_policy::DomainZones;
use tdns_policy::selector::{GroupSelector, ListenerRule};
use tdns_wire::datagram::{BlockingMode, BlockingSoa};

use super::{Subscriptions, invalid};

pub(super) struct PreparedPolicy {
    selector: GroupSelector<usize>,
    groups: Vec<(AdvancedGroup, Vec<GroupFeed>)>,
}

impl PreparedPolicy {
    pub(super) fn compile(config: AdvancedBlocking) -> io::Result<Self> {
        let groups = config
            .groups
            .into_iter()
            .map(|entry| {
                let domains = DomainZones::configured(entry.allow, entry.block)
                    .ok_or_else(|| invalid("invalid Advanced Blocking domain rule"))?
                    .with_patterns(&entry.allow_regex, &entry.block_regex)
                    .map_err(invalid)?;
                let group = AdvancedGroup {
                    name: entry.name,
                    enabled: entry.enabled,
                    reporting: entry.reporting,
                    domains,
                    mode: response_mode(entry.response),
                    feeds: Vec::new(),
                };
                Ok((group, entry.feeds))
            })
            .collect::<io::Result<_>>()?;
        let listeners = config
            .listeners
            .into_iter()
            .map(|(endpoint, group)| {
                let rule = match endpoint {
                    ListenerEndpoint::Socket(address) => ListenerRule::Socket(address),
                    ListenerEndpoint::Host { host, port } => {
                        ListenerRule::Host { name: host, port }
                    }
                };
                (rule, group)
            })
            .collect();
        Ok(Self {
            selector: GroupSelector::new(listeners, config.networks),
            groups,
        })
    }

    pub(super) fn activate(
        self,
        subscriptions: &Subscriptions,
        authority: BlockingSoa,
    ) -> io::Result<AdvancedPolicy> {
        let mut groups = Vec::with_capacity(self.groups.len());
        for (mut group, rules) in self.groups {
            for feed in rules {
                let (rules, source) = subscriptions
                    .get(&feed.id)
                    .ok_or_else(|| invalid("missing Advanced Blocking feed subscription"))?;
                let kind = match feed.format {
                    AdvancedFeedFormat::Hosts(_) => AdvancedFeedKind::Hosts,
                    AdvancedFeedFormat::Regex(_) => AdvancedFeedKind::Regex,
                    AdvancedFeedFormat::Adblock => AdvancedFeedKind::Adblock,
                };
                group.feeds.push(AdvancedFeed {
                    rules: rules.clone(),
                    source: source.clone(),
                    kind,
                    mode: feed.response.map(response_mode),
                });
            }
            groups.push(group);
        }
        Ok(AdvancedPolicy::new(self.selector, groups, authority))
    }
}

fn response_mode(response: BlockingResponse) -> BlockingMode {
    match response {
        BlockingResponse::NxDomain => BlockingMode::NxDomain,
        BlockingResponse::Addresses { ipv4, ipv6 } => BlockingMode::Addresses { ipv4, ipv6 },
    }
}
