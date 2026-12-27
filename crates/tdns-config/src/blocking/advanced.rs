use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::IpNet;
use serde::Deserialize;

use super::{AdvancedFeedFormat, FeedFormat, invalid, valid_id};

pub struct AdvancedBlocking {
    pub groups: Vec<BlockingGroup>,
    pub listeners: Vec<(ListenerEndpoint, usize)>,
    pub networks: Vec<(IpNet, usize)>,
}

pub struct BlockingGroup {
    pub name: String,
    pub enabled: bool,
    pub reporting: bool,
    pub allow: Vec<String>,
    pub block: Vec<String>,
    pub allow_regex: Vec<String>,
    pub block_regex: Vec<String>,
    pub response: BlockingResponse,
    pub feeds: Vec<GroupFeed>,
}

pub struct GroupFeed {
    pub id: String,
    pub format: AdvancedFeedFormat,
    pub response: Option<BlockingResponse>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum BlockingResponse {
    NxDomain,
    Addresses {
        #[serde(default)]
        ipv4: Vec<Ipv4Addr>,
        #[serde(default)]
        ipv6: Vec<Ipv6Addr>,
    },
}

impl BlockingResponse {
    fn for_feed(self, group: &Self) -> Self {
        match (self, group) {
            (
                Self::Addresses { mut ipv4, mut ipv6 },
                Self::Addresses {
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
                Self::Addresses { ipv4, ipv6 }
            }
            (response, _) => response,
        }
    }
}

#[derive(Clone, Deserialize, Eq, Hash, PartialEq)]
#[serde(untagged, deny_unknown_fields)]
pub enum ListenerEndpoint {
    Socket(SocketAddr),
    Host {
        host: String,
        #[serde(default)]
        port: u16,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawAdvanced {
    groups: Vec<RawGroup>,
    #[serde(default)]
    listeners: Vec<RawListener>,
    #[serde(default)]
    networks: Vec<RawNetwork>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroup {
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
    feeds: Vec<RawGroupFeed>,
    response: Option<BlockingResponse>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroupFeed {
    id: String,
    response: Option<BlockingResponse>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawListener {
    endpoint: ListenerEndpoint,
    group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetwork {
    network: String,
    group: String,
}

fn enabled() -> bool {
    true
}

impl RawAdvanced {
    pub(super) fn validate(
        self,
        formats: &HashMap<String, FeedFormat>,
    ) -> io::Result<AdvancedBlocking> {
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
            let response = entry.response.unwrap_or(BlockingResponse::Addresses {
                ipv4: Vec::new(),
                ipv6: Vec::new(),
            });
            let mut members = HashSet::new();
            let mut feeds = Vec::with_capacity(entry.feeds.len());
            for feed in entry.feeds {
                let Some(FeedFormat::Advanced(format)) = formats.get(&feed.id) else {
                    return Err(invalid(
                        "Advanced Blocking group references an unknown or core feed",
                    ));
                };
                if !members.insert(feed.id.clone()) {
                    return Err(invalid(
                        "Advanced Blocking group lists a feed more than once",
                    ));
                }
                used_feeds.insert(feed.id.clone());
                feeds.push(GroupFeed {
                    id: feed.id,
                    format: *format,
                    response: feed.response.map(|override_| override_.for_feed(&response)),
                });
            }
            groups.push(BlockingGroup {
                name: entry.name,
                enabled: entry.enabled,
                reporting: entry.reporting,
                allow: entry.allow,
                block: entry.block,
                allow_regex: entry.allow_regex,
                block_regex: entry.block_regex,
                response,
                feeds,
            });
        }
        if formats.iter().any(|(id, format)| {
            matches!(format, FeedFormat::Advanced(_)) && !used_feeds.contains(id)
        }) {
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
        for RawListener {
            mut endpoint,
            group: name,
        } in self.listeners
        {
            if let ListenerEndpoint::Host { host, .. } = &mut endpoint {
                if !valid_listener_host(host) {
                    return Err(invalid("invalid Advanced Blocking listener hostname"));
                }
                host.make_ascii_lowercase();
            }
            if !endpoints.insert(endpoint.clone()) {
                return Err(invalid("duplicate Advanced Blocking listener endpoint"));
            }
            listeners.push((endpoint, group(&name)?));
        }
        let mut prefixes = HashSet::new();
        let mut networks = Vec::with_capacity(self.networks.len());
        for RawNetwork {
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
        Ok(AdvancedBlocking {
            groups,
            listeners,
            networks,
        })
    }
}

/// Hostname syntax shared by configured rules and local policy checks.
pub fn valid_listener_host(host: &str) -> bool {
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
