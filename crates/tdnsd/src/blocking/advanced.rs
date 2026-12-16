use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::IpNet;
use serde::Deserialize;
use tdns_engine::blocking::{AdvancedFeed, AdvancedFeedKind, AdvancedGroup, AdvancedPolicy};
use tdns_policy::selector::{GroupSelector, ListenerRule};
use tdns_policy::{DomainZones, FeedFormat};
use tdns_wire::datagram::{BlockingMode, BlockingSoa};

use super::{Subscriptions, invalid, valid_id};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdvancedConfig {
    groups: Vec<GroupConfig>,
    #[serde(default)]
    listeners: Vec<ListenerConfig>,
    #[serde(default)]
    networks: Vec<NetworkConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupConfig {
    name: String,
    #[serde(default = "enabled")]
    enabled: bool,
    #[serde(default)]
    reporting: bool,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    block: Vec<String>,
    #[serde(default)]
    allow_regex: Vec<String>,
    #[serde(default)]
    block_regex: Vec<String>,
    #[serde(default)]
    feeds: Vec<FeedConfig>,
    response: Option<ResponseConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedConfig {
    id: String,
    response: Option<ResponseConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
enum ResponseConfig {
    NxDomain,
    Addresses {
        #[serde(default)]
        ipv4: Vec<Ipv4Addr>,
        #[serde(default)]
        ipv6: Vec<Ipv6Addr>,
    },
}

impl From<ResponseConfig> for BlockingMode {
    fn from(response: ResponseConfig) -> Self {
        match response {
            ResponseConfig::NxDomain => Self::NxDomain,
            ResponseConfig::Addresses { ipv4, ipv6 } => Self::Addresses { ipv4, ipv6 },
        }
    }
}

impl ResponseConfig {
    fn for_feed(self, group: &BlockingMode) -> BlockingMode {
        match (self, group) {
            (
                Self::Addresses { mut ipv4, mut ipv6 },
                BlockingMode::Addresses {
                    ipv4: group_ipv4,
                    ipv6: group_ipv6,
                },
            ) => {
                if ipv4.is_empty() {
                    ipv4.clone_from(group_ipv4);
                }
                if ipv6.is_empty() {
                    ipv6.clone_from(group_ipv6);
                }
                BlockingMode::Addresses { ipv4, ipv6 }
            }
            (response, _) => response.into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListenerConfig {
    endpoint: Endpoint,
    group: String,
}

#[derive(Clone, Deserialize, Eq, Hash, PartialEq)]
#[serde(untagged, deny_unknown_fields)]
enum Endpoint {
    Socket(SocketAddr),
    Host {
        host: String,
        #[serde(default)]
        port: u16,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkConfig {
    network: String,
    group: String,
}

fn enabled() -> bool {
    true
}

pub(super) struct Validated {
    selector: GroupSelector<usize>,
    groups: Vec<(AdvancedGroup, Vec<ScopedFeed>)>,
}

struct ScopedFeed {
    id: String,
    kind: AdvancedFeedKind,
    mode: Option<BlockingMode>,
}

impl AdvancedConfig {
    pub(super) fn validate(self, formats: &HashMap<String, FeedFormat>) -> io::Result<Validated> {
        if self.groups.is_empty() {
            return Err(invalid("Advanced Blocking requires at least one group"));
        }
        let mut group_ids = HashMap::new();
        let mut used_feeds = HashSet::new();
        let mut groups = Vec::with_capacity(self.groups.len());
        for entry in self.groups {
            if !valid_id(&entry.name)
                || group_ids.insert(entry.name.clone(), groups.len()).is_some()
            {
                return Err(invalid(
                    "Advanced Blocking group names must be unique and contain 1 to 32 letters, digits, hyphens or underscores",
                ));
            }
            let domains = DomainZones::configured(entry.allow, entry.block)
                .ok_or_else(|| invalid("invalid Advanced Blocking domain rule"))?
                .with_patterns(&entry.allow_regex, &entry.block_regex)
                .map_err(invalid)?;
            let mode = entry
                .response
                .map(Into::into)
                .unwrap_or(BlockingMode::Addresses {
                    ipv4: Vec::new(),
                    ipv6: Vec::new(),
                });
            let mut members = HashSet::new();
            let mut feeds = Vec::with_capacity(entry.feeds.len());
            for feed in entry.feeds {
                let kind = match formats.get(&feed.id) {
                    Some(FeedFormat::AdvancedHosts(_)) => AdvancedFeedKind::Hosts,
                    Some(FeedFormat::AdvancedRegex(_)) => AdvancedFeedKind::Regex,
                    Some(FeedFormat::AdvancedAdblock) => AdvancedFeedKind::Adblock,
                    _ => {
                        return Err(invalid(
                            "Advanced Blocking group references an unknown or core feed",
                        ));
                    }
                };
                if !members.insert(feed.id.clone()) {
                    return Err(invalid(
                        "Advanced Blocking group lists a feed more than once",
                    ));
                }
                used_feeds.insert(feed.id.clone());
                feeds.push(ScopedFeed {
                    id: feed.id,
                    kind,
                    mode: feed.response.map(|response| response.for_feed(&mode)),
                });
            }
            groups.push((
                AdvancedGroup {
                    name: entry.name,
                    enabled: entry.enabled,
                    reporting: entry.reporting,
                    domains,
                    mode,
                    feeds: Vec::new(),
                },
                feeds,
            ));
        }
        if formats
            .iter()
            .any(|(id, format)| !matches!(format, FeedFormat::Core(_)) && !used_feeds.contains(id))
        {
            return Err(invalid(
                "each Advanced Blocking feed must belong to a group",
            ));
        }
        let group = |name: &str| {
            group_ids
                .get(name)
                .copied()
                .ok_or_else(|| invalid("Advanced Blocking selection references an unknown group"))
        };
        let mut endpoints = HashSet::new();
        let mut listeners = Vec::with_capacity(self.listeners.len());
        for ListenerConfig {
            mut endpoint,
            group: name,
        } in self.listeners
        {
            if let Endpoint::Host { host, .. } = &mut endpoint {
                if !valid_host(host) {
                    return Err(invalid("invalid Advanced Blocking listener hostname"));
                }
                host.make_ascii_lowercase();
            }
            if !endpoints.insert(endpoint.clone()) {
                return Err(invalid("duplicate Advanced Blocking listener endpoint"));
            }
            let rule = match endpoint {
                Endpoint::Socket(address) => ListenerRule::Socket(address),
                Endpoint::Host { host, port } => ListenerRule::Host { name: host, port },
            };
            listeners.push((rule, group(&name)?));
        }
        let mut prefixes = HashSet::new();
        let mut networks = Vec::with_capacity(self.networks.len());
        for NetworkConfig {
            network,
            group: name,
        } in self.networks
        {
            let network = network
                .parse::<IpNet>()
                .map_err(|_| invalid("invalid Advanced Blocking network"))?
                .trunc();
            if !prefixes.insert(network) {
                return Err(invalid("duplicate Advanced Blocking network"));
            }
            networks.push((network, group(&name)?));
        }
        Ok(Validated {
            selector: GroupSelector::new(listeners, networks),
            groups,
        })
    }
}

impl Validated {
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
                group.feeds.push(AdvancedFeed {
                    rules: rules.clone(),
                    source: source.clone(),
                    kind: feed.kind,
                    mode: feed.mode,
                });
            }
            groups.push(group);
        }
        Ok(AdvancedPolicy::new(self.selector, groups, authority))
    }
}

fn valid_host(host: &str) -> bool {
    host.len() <= 254
        && host
            .strip_suffix('.')
            .unwrap_or(host)
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
}
