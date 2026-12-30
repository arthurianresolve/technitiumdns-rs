//! Validated, development-stage native forwarding routes for concrete peers.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use http::Uri;
use sha2::{Digest, Sha256};
use tdns_config::forwarding::{ForwardingConfig, MAX_CONFIG_BYTES, Protocol};
use tdns_policy::forwarding::{ForwardTarget, ForwardTransport, ForwardingPolicy};
use tdns_resolver::{PeerForwarder, PeerProtocol};
// Q046-SCOPE-EXCLUDE-BEGIN multi-target-config-cap
use tdns_resolver::MAX_MULTI_TARGETS;
// Q046-SCOPE-EXCLUDE-END multi-target-config-cap
use tdns_transport::{DoqTrust, TlsTrust};

pub(crate) type Forwarders = HashMap<Arc<ForwardTarget>, PeerForwarder>;

#[derive(Clone)]
pub(crate) struct Peer {
    pub(crate) address: SocketAddr,
    pub(crate) protocol: PeerProtocol,
    pub(crate) tls_name: Option<String>,
    pub(crate) doh_uri: Option<String>,
    pub(crate) connection_pool: Option<tdns_transport::ConnectionPoolSettings>,
}

/// Parsed targets and trust material for one candidate configuration.
/// [`Self::bind`] attaches the shared resolver state before publication.
pub(crate) struct Prepared {
    pub(crate) identity: [u8; 32],
    policy: ForwardingPolicy,
    peers: HashMap<Arc<ForwardTarget>, Peer>,
    pub(crate) first: Option<Peer>,
    trust: Option<TlsTrust>,
    doh_trust: Option<TlsTrust>,
    quic_trust: Option<DoqTrust>,
}

impl Prepared {
    pub(crate) fn load(path: &Path, ca: Option<&Path>, require_hybrid: bool) -> io::Result<Self> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(invalid("forwarding configuration exceeds 128 KiB"));
        }
        let config = ForwardingConfig::read(bytes.as_slice())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let mut peers = HashMap::new();
        let mut pool_settings = HashMap::new();
        let mut first = None;
        let mut trust = None;
        let mut doh_trust = None;
        let mut quic_trust = None;
        let mut ca_pem = None;
        if config.enabled {
            let mut loaded = vec![false; config.forwarders.len()];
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
                    // Q046-SCOPE-EXCLUDE-BEGIN multi-target-config-cap
                    if count > MAX_MULTI_TARGETS {
                        return Err(invalid(format!(
                            "route exceeds {MAX_MULTI_TARGETS} configured forward targets"
                        )));
                    }
                    // Q046-SCOPE-EXCLUDE-END multi-target-config-cap
                    for &index in &rule.forwarders {
                        // Count every target per rule above, but parse each
                        // active forwarder only once across all groups.
                        if loaded[index] {
                            continue;
                        }
                        loaded[index] = true;
                        let forwarder = &config.forwarders[index];
                        if forwarder.validate_dnssec && !forwarder.addresses.is_empty() {
                            return Err(invalid(
                                "route requires DNSSEC validation that is not available",
                            ));
                        }
                        let (transport, protocol) = match forwarder.protocol {
                            Protocol::Udp => (ForwardTransport::Udp, PeerProtocol::Udp),
                            Protocol::Tcp => (ForwardTransport::Tcp, PeerProtocol::Tcp),
                            Protocol::Tls => (ForwardTransport::Tls, PeerProtocol::Tls),
                            Protocol::Https => (ForwardTransport::Https, PeerProtocol::Https),
                            Protocol::Quic => (ForwardTransport::Quic, PeerProtocol::Quic),
                        };
                        for endpoint in &forwarder.addresses {
                            let (address, tls_name, doh_uri) = match protocol {
                                PeerProtocol::Tls => {
                                    if trust.is_none() {
                                        let pem = cached_ca(&mut ca_pem, ca)?;
                                        trust = Some(if require_hybrid {
                                            TlsTrust::from_pem_requiring_hybrid(pem)?
                                        } else {
                                            TlsTrust::from_pem(pem)?
                                        });
                                    }
                                    let (address, name) = parse_tls_peer(endpoint)?;
                                    (address, Some(name), None)
                                }
                                PeerProtocol::Https => {
                                    if doh_trust.is_none() {
                                        let pem = cached_ca(&mut ca_pem, ca)?;
                                        doh_trust = Some(if require_hybrid {
                                            TlsTrust::from_doh_pem_requiring_hybrid(pem)?
                                        } else {
                                            TlsTrust::from_doh_pem(pem)?
                                        });
                                    }
                                    let (address, name, uri) = parse_https_peer(endpoint)?;
                                    (address, Some(name), Some(uri))
                                }
                                PeerProtocol::Quic => {
                                    if quic_trust.is_none() {
                                        let pem = cached_ca(&mut ca_pem, ca)?;
                                        quic_trust = Some(if require_hybrid {
                                            DoqTrust::from_pem_requiring_hybrid(pem)?
                                        } else {
                                            DoqTrust::from_pem(pem)?
                                        });
                                    }
                                    let (address, name) = parse_quic_peer(endpoint)?;
                                    (address, Some(name), None)
                                }
                                _ => (parse_peer(endpoint, 53)?, None, None),
                            };
                            let peer = Peer {
                                address,
                                protocol,
                                tls_name,
                                doh_uri,
                                connection_pool: forwarder.connection_pool,
                            };
                            let capacity_address = match address {
                                SocketAddr::V6(v6) => {
                                    v6.ip().to_ipv4_mapped().map_or(address, |ip| {
                                        SocketAddr::new(ip.into(), address.port())
                                    })
                                }
                                _ => address,
                            };
                            let settings = forwarder.connection_pool.unwrap_or_default();
                            if let Some(previous) =
                                pool_settings.insert((transport, capacity_address), settings)
                                && previous != settings
                            {
                                return Err(invalid(
                                    "conflicting connectionPool settings for one upstream endpoint",
                                ));
                            }
                            first.get_or_insert_with(|| peer.clone());
                            peers.insert(
                                Arc::new(ForwardTarget {
                                    transport,
                                    endpoint: endpoint.clone(),
                                    validate_dnssec: false,
                                }),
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
        let mut identity = Sha256::new();
        identity.update(b"tdnsd forwarding inputs v1\0");
        identity.update([u8::from(require_hybrid)]);
        identity.update((bytes.len() as u64).to_be_bytes());
        identity.update(bytes);
        if let Some(pem) = ca_pem {
            identity.update((pem.len() as u64).to_be_bytes());
            identity.update(pem);
        } else {
            identity.update(0u64.to_be_bytes());
        }
        Ok(Self {
            identity: identity.finalize().into(),
            policy,
            peers,
            first,
            trust,
            doh_trust,
            quic_trust,
        })
    }

    /// Build all targets against the shared cache and work limits before
    /// publishing this generation. An inactive policy can have no base peer.
    pub(crate) fn bind(
        self,
        base: Option<&PeerForwarder>,
    ) -> io::Result<(ForwardingPolicy, Forwarders)> {
        let mut forwarders = Forwarders::with_capacity(self.peers.len());
        for (target, peer) in self.peers {
            let base = base.ok_or_else(|| invalid("missing base forwarder"))?;
            let name = || {
                peer.tls_name
                    .as_deref()
                    .ok_or_else(|| invalid("missing TLS name"))
            };
            let forwarder = match peer.protocol {
                PeerProtocol::Tls => base.for_tls_peer(
                    peer.address,
                    name()?,
                    self.trust
                        .clone()
                        .ok_or_else(|| invalid("missing DoT trust"))?,
                ),
                PeerProtocol::Https => base.for_https_peer(
                    peer.address,
                    name()?,
                    peer.doh_uri
                        .as_deref()
                        .ok_or_else(|| invalid("missing DoH URI"))?,
                    self.doh_trust
                        .clone()
                        .ok_or_else(|| invalid("missing DoH trust"))?,
                ),
                PeerProtocol::Quic => base.for_quic_peer(
                    peer.address,
                    name()?,
                    self.quic_trust
                        .clone()
                        .ok_or_else(|| invalid("missing DoQ trust"))?,
                ),
                PeerProtocol::Udp | PeerProtocol::Tcp => base.for_peer(peer.address, peer.protocol),
            }
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            let forwarder = match peer.protocol {
                PeerProtocol::Udp | PeerProtocol::Tcp => forwarder,
                _ => forwarder
                    .prepare_connection_pool_settings(peer.connection_pool.unwrap_or_default())
                    .map_err(|_| invalid("connectionPool conflicts with a registered upstream"))?,
            };
            forwarders.insert(target, forwarder);
        }
        Ok((self.policy, forwarders))
    }
}

fn read_ca(ca: Option<&Path>) -> io::Result<Vec<u8>> {
    let ca = ca.ok_or_else(|| invalid("TLS route requires --forwarding-ca"))?;
    let file = File::open(ca)?;
    let mut pem = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut pem)?;
    if pem.len() > 1024 * 1024 {
        return Err(invalid("upstream CA PEM exceeds 1 MiB"));
    }
    Ok(pem)
}

fn cached_ca<'a>(cached: &'a mut Option<Vec<u8>>, path: Option<&Path>) -> io::Result<&'a [u8]> {
    if cached.is_none() {
        *cached = Some(read_ca(path)?);
    }
    cached
        .as_deref()
        .ok_or_else(|| invalid("forwarding CA was not retained"))
}

fn parse_https_peer(endpoint: &str) -> io::Result<(SocketAddr, String, String)> {
    let (url, bootstrap) = match endpoint.split_once(" (") {
        Some((url, bootstrap)) => (
            url,
            Some(
                bootstrap
                    .strip_suffix(')')
                    .ok_or_else(|| invalid("invalid DoH bootstrap"))?,
            ),
        ),
        None => (endpoint, None),
    };
    let uri: Uri = url.parse().map_err(|_| invalid("invalid DoH URI"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| invalid("DoH URI has no authority"))?;
    let name = authority.host().trim_matches(['[', ']']);
    let port = uri.port_u16().unwrap_or(443);
    if uri.scheme_str() != Some("https")
        || name.is_empty()
        || authority.as_str().contains('@')
        || port == 0
        || uri.path().is_empty()
        || TlsTrust::validate_name(name).is_err()
    {
        return Err(invalid("invalid DoH URI or certificate name"));
    }
    let address = match bootstrap {
        Some(bootstrap) => parse_peer(bootstrap, port)?,
        None => parse_peer(name, port)?,
    };
    if address.port() != port {
        return Err(invalid("DoH bootstrap port differs from endpoint port"));
    }
    let uri = if uri.path() == "/" && !url["https://".len()..].contains('/') {
        if uri.query().is_some() {
            return Err(invalid("DoH URI needs a path before a query"));
        }
        format!("{url}/dns-query")
    } else {
        url.to_owned()
    };
    Ok((address, name.to_ascii_lowercase(), uri))
}

fn parse_tls_peer(endpoint: &str) -> io::Result<(SocketAddr, String)> {
    let endpoint = endpoint.strip_prefix("tls://").unwrap_or(endpoint);
    let (authority, bootstrap) = match endpoint.split_once(" (") {
        Some((authority, bootstrap)) => (
            authority,
            Some(
                bootstrap
                    .strip_suffix(')')
                    .ok_or_else(|| invalid("invalid TLS bootstrap"))?,
            ),
        ),
        None => (endpoint, None),
    };
    if let Some(bootstrap) = bootstrap {
        let (name, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| invalid("TLS name requires a port"))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| invalid("invalid TLS port"))?;
        if port == 0 || name.is_empty() || name.contains(['/', '@', '?', '#', '[', ']']) {
            return Err(invalid("invalid TLS authority"));
        }
        let address = parse_peer(bootstrap, port)?;
        if address.port() != port {
            return Err(invalid("TLS bootstrap port differs from endpoint port"));
        }
        if TlsTrust::validate_name(name).is_err() {
            return Err(invalid("invalid TLS certificate name"));
        }
        Ok((address, name.to_ascii_lowercase()))
    } else {
        let address = parse_peer(authority, 853)?;
        Ok((address, address.ip().to_string()))
    }
}

fn parse_quic_peer(endpoint: &str) -> io::Result<(SocketAddr, String)> {
    let endpoint = endpoint.strip_prefix("quic://").unwrap_or(endpoint);
    if endpoint.contains("://") {
        return Err(invalid("invalid DoQ endpoint scheme"));
    }
    if let Some(ip) = endpoint
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        let ip = ip
            .parse::<IpAddr>()
            .map_err(|_| invalid("invalid DoQ IP address"))?;
        let address = parse_peer(&ip.to_string(), 853)?;
        return Ok((address, ip.to_string()));
    }
    parse_tls_peer(endpoint)
}

fn parse_peer(endpoint: &str, default_port: u16) -> io::Result<SocketAddr> {
    let address = endpoint
        .parse::<SocketAddr>()
        .or_else(|_| {
            endpoint
                .parse::<IpAddr>()
                .map(|ip| SocketAddr::new(ip, default_port))
        })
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

// Q046-SCOPE-EXCLUDE-BEGIN error-only-config-rejection
fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
// Q046-SCOPE-EXCLUDE-END error-only-config-rejection

#[cfg(test)]
mod tests {
    use super::{parse_https_peer, parse_quic_peer};

    #[test]
    fn quic_requires_a_concrete_peer_and_matching_bootstrap_port() {
        let (peer, name) = parse_quic_peer("quic://localhost:55304 (127.0.0.1:55304)").unwrap();
        assert_eq!(peer.to_string(), "127.0.0.1:55304");
        assert_eq!(name, "localhost");
        let (peer, name) = parse_quic_peer("quic://[::1]").unwrap();
        assert_eq!(peer.to_string(), "[::1]:853");
        assert_eq!(name, "::1");
        for endpoint in [
            "quic://localhost:853",
            "quic://localhost:853 (127.0.0.1:854)",
            "quic://localhost:0 (127.0.0.1:0)",
            "tls://127.0.0.1:853",
            "quic://224.0.0.1:853",
        ] {
            assert!(parse_quic_peer(endpoint).is_err(), "accepted {endpoint}");
        }
    }

    #[test]
    fn https_requires_concrete_bootstrap_and_matching_port() {
        let (peer, name, uri) =
            parse_https_peer("https://doh.example:55304/dns-query (127.0.0.1)").unwrap();
        assert_eq!(peer.to_string(), "127.0.0.1:55304");
        assert_eq!(name, "doh.example");
        assert_eq!(uri, "https://doh.example:55304/dns-query");
        let (_, _, uri) = parse_https_peer("https://127.0.0.1").unwrap();
        assert_eq!(uri, "https://127.0.0.1/dns-query");
        let (peer, name, uri) = parse_https_peer("https://[::1]:55304/dns-query").unwrap();
        assert_eq!(peer.to_string(), "[::1]:55304");
        assert_eq!(name, "::1");
        assert_eq!(uri, "https://[::1]:55304/dns-query");
        for endpoint in [
            "http://127.0.0.1/dns-query",
            "https://doh.example/dns-query",
            "https://user@127.0.0.1/dns-query",
            "https://doh.example:443/dns-query (127.0.0.1:444)",
            "https://127.0.0.1?token=hidden",
            "https://127.0.0.1:0/dns-query",
        ] {
            assert!(parse_https_peer(endpoint).is_err(), "accepted {endpoint}");
        }
    }
}
