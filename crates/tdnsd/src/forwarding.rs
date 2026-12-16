//! Validated, development-stage native forwarding routes for concrete peers.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use tdns_config::forwarding::{ForwardingConfig, Protocol};
use tdns_policy::forwarding::{ForwardTarget, ForwardTransport, ForwardingPolicy};
use tdns_resolver::PeerProtocol;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct TargetKey {
    transport: ForwardTransport,
    endpoint: String,
}

impl TargetKey {
    pub(crate) fn selected(target: &ForwardTarget) -> Self {
        Self {
            transport: target.transport,
            endpoint: target.endpoint.clone(),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Peer {
    pub(crate) address: SocketAddr,
    pub(crate) protocol: PeerProtocol,
}

pub(crate) struct Prepared {
    pub(crate) policy: ForwardingPolicy,
    pub(crate) peers: HashMap<TargetKey, Peer>,
    pub(crate) first: Option<Peer>,
}

impl Prepared {
    pub(crate) fn load(path: &Path) -> io::Result<Self> {
        let config = ForwardingConfig::read(File::open(path)?)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let mut peers = HashMap::new();
        let mut first = None;
        if config.enabled {
            for group in &config.groups {
                if !group.enabled {
                    continue;
                }
                for rule in &group.rules {
                    if rule.domains.is_empty() {
                        continue;
                    }
                    let count: usize = rule
                        .forwarders
                        .iter()
                        .map(|&index| config.forwarders[index].addresses.len())
                        .sum();
                    if count == 0 {
                        continue;
                    }
                    if count > 1 {
                        return Err(invalid(
                            "route has multiple forward targets; failover is not available",
                        ));
                    }
                    for &index in &rule.forwarders {
                        let forwarder = &config.forwarders[index];
                        if forwarder.validate_dnssec && !forwarder.addresses.is_empty() {
                            return Err(invalid(
                                "route requires DNSSEC validation that is not available",
                            ));
                        }
                        let (transport, protocol) = match forwarder.protocol {
                            Protocol::Udp => (ForwardTransport::Udp, PeerProtocol::Udp),
                            Protocol::Tcp => (ForwardTransport::Tcp, PeerProtocol::Tcp),
                            _ => return Err(invalid("route transport is not available")),
                        };
                        for endpoint in &forwarder.addresses {
                            let address = parse_peer(endpoint)?;
                            let peer = Peer { address, protocol };
                            first.get_or_insert(peer);
                            peers.insert(
                                TargetKey {
                                    transport,
                                    endpoint: endpoint.clone(),
                                },
                                peer,
                            );
                        }
                    }
                }
            }
        }
        let (policy, _) = ForwardingPolicy::from_config(config, |_| {
            Err(invalid(
                "AdGuard upstream files are not available in the daemon",
            ))
        })?;
        Ok(Self {
            policy,
            peers,
            first,
        })
    }
}

fn parse_peer(endpoint: &str) -> io::Result<SocketAddr> {
    let address = endpoint
        .parse::<SocketAddr>()
        .or_else(|_| endpoint.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| invalid("route requires a concrete IP peer with an optional port"))?;
    if address.port() == 0
        || address.ip().is_unspecified()
        || address.ip().is_multicast()
        || matches!(address.ip(), IpAddr::V4(ip) if ip.is_broadcast())
    {
        return Err(invalid(
            "route requires a concrete unicast peer and nonzero port",
        ));
    }
    Ok(address)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
