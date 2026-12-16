//! Listener and client group selection for Advanced Blocking.

use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;

pub enum ListenerRule {
    Socket(SocketAddr),
    Host { name: String, port: u16 },
}

#[derive(Default)]
pub struct ListenerContext<'a> {
    pub doh: Option<(&'a str, u16)>,
    pub domain: Option<(&'a str, u16)>,
    pub socket: Option<SocketAddr>,
}

pub struct GroupSelector<G> {
    listeners: Vec<(ListenerRule, G)>,
    networks: Vec<(IpNet, G)>,
}

impl<G> GroupSelector<G> {
    pub fn new(listeners: Vec<(ListenerRule, G)>, networks: Vec<(IpNet, G)>) -> Self {
        Self {
            listeners,
            networks,
        }
    }

    pub fn select(&self, listener: ListenerContext<'_>, client: IpAddr) -> Option<&G> {
        for (host, port) in [listener.doh, listener.domain].into_iter().flatten() {
            if let Some(group) = self.listeners.iter().find_map(|(rule, group)| match rule {
                ListenerRule::Host {
                    name,
                    port: rule_port,
                } if name.eq_ignore_ascii_case(host) && (*rule_port == 0 || *rule_port == port) => {
                    Some(group)
                }
                _ => None,
            }) {
                return Some(group);
            }
        }
        if let Some(address) = listener.socket
            && let Some(group) = self.listeners.iter().find_map(|(rule, group)| match rule {
                ListenerRule::Socket(expected) if socket_matches(*expected, address) => Some(group),
                _ => None,
            })
        {
            return Some(group);
        }
        self.select_network(client).map(|(_, group)| group)
    }

    pub(crate) fn select_network(&self, client: IpAddr) -> Option<(IpNet, &G)> {
        let mut longest: Option<(IpNet, &G)> = None;
        for (network, group) in &self.networks {
            if network.contains(&client)
                && longest.is_none_or(|(selected, _)| network.prefix_len() > selected.prefix_len())
            {
                longest = Some((*network, group));
            }
        }
        longest
    }
}

fn socket_matches(expected: SocketAddr, actual: SocketAddr) -> bool {
    if expected.port() != 0 && expected.port() != actual.port() {
        return false;
    }
    match (expected, actual) {
        (SocketAddr::V4(expected), SocketAddr::V4(actual)) => expected.ip() == actual.ip(),
        (SocketAddr::V6(expected), SocketAddr::V6(actual)) => {
            expected.ip() == actual.ip() && expected.scope_id() == actual.scope_id()
        }
        _ => false,
    }
}
